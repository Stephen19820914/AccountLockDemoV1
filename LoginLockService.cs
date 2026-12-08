using System.Net;
using System.Net.Sockets;
using System.Text;
using Microsoft.Extensions.Options;

namespace AccountLockDemo;

public enum LoginStatus { Success, WrongPassword, MustWait, Locked }

/// <param name="Remaining">還可以再錯幾次，再多錯一次就鎖定</param>
public record LoginResult(LoginStatus Status, int Remaining = 0, int WaitSeconds = 0);

public class LoginLockService(LockStore store, IOptions<LoginLockOptions> options)
{
    private static readonly TimeSpan AccountMemory = TimeSpan.FromDays(90);
    private readonly LoginLockOptions _options = options.Value;

    /// <summary>
    /// 所有登入都必須經過這裡。verifyPassword 只有在帳號和 IP 都沒鎖定時才會執行，
    /// 而且一次只處理一個登入，同時送出大量請求也無法多猜。
    /// </summary>
    public Task<LoginResult> TryLoginAsync(
        IPAddress? remoteIp, string userName, Func<Task<bool>> verifyPassword)
    {
        var ip = NormalizeIp(remoteIp);
        var account = NormalizeAccount(userName);

        return store.RunAsync(async state =>
        {
            var now = DateTimeOffset.UtcNow;
            var ipCanLock = !_options.NeverLockIps.Any(x => NormalizeIp(x) == ip);
            state.Failures.RemoveAll(x => x.Time < now - AccountMemory);

            // 1. 已鎖定：密碼正確也不給登入
            if (state.IsLocked(LockKind.Account, account) ||
                (ipCanLock && state.IsLocked(LockKind.Ip, ip)))
                return new LoginResult(LoginStatus.Locked);

            // 2. 等待時間還沒到（ProgressiveDelay 開啟時才有）
            var wait = GetWaitSeconds(state, account, ip, now);
            if (wait > 0) return new LoginResult(LoginStatus.MustWait, WaitSeconds: wait);

            // 3. 密碼正確
            if (await verifyPassword())
            {
                foreach (var f in state.Failures.Where(x => x.Account == account))
                {
                    f.CountsForAccount = false;
                    // 只抵銷「這個帳號在這個 IP」的錯誤，
                    // 攻擊者用自己的帳號登入，洗不掉他猜別人密碼的紀錄
                    if (f.Ip == ip) f.CountsForIp = false;
                }
                RemoveUnused(state);
                return new LoginResult(LoginStatus.Success);
            }

            // 4. 密碼錯誤：記錄，超過上限就鎖定
            now = DateTimeOffset.UtcNow;
            state.Failures.Add(new FailureRecord { Account = account, Ip = ip, Time = now });

            var accountFailures = state.Failures.Count(x => x.CountsForAccount && x.Account == account);
            var ipFailures = !ipCanLock ? 0 : state.Failures.Count(x => x.CountsForIp && x.Ip == ip &&
                x.Time > now.AddHours(-_options.IpFailureWindowHours));

            var lockAccount = accountFailures > _options.MaxFailures;
            var lockIp = ipCanLock && (lockAccount || ipFailures > _options.MaxFailures);

            if (lockAccount) AddLock(state, LockKind.Account, account, ip, now);
            if (lockIp) AddLock(state, LockKind.Ip, ip, account, now);
            if (lockAccount || lockIp) return new LoginResult(LoginStatus.Locked);

            return new LoginResult(LoginStatus.WrongPassword,
                _options.MaxFailures - Math.Max(accountFailures, ipFailures),
                GetWaitSeconds(state, account, ip, now));
        });
    }

    /// <summary>解鎖並把錯誤次數歸零。</summary>
    public Task<bool> UnlockAsync(LockKind kind, string value, string by)
    {
        value = kind == LockKind.Account ? NormalizeAccount(value) : NormalizeIp(value);

        return store.RunAsync(state =>
        {
            var removed = state.Locks.RemoveAll(x => x.Kind == kind && x.Value == value) > 0;
            if (removed)
            {
                foreach (var f in state.Failures)
                {
                    if (kind == LockKind.Account && f.Account == value) f.CountsForAccount = false;
                    if (kind == LockKind.Ip && f.Ip == value) f.CountsForIp = false;
                }
                RemoveUnused(state);
                AddAudit(state, "解鎖", kind, value, by);
            }
            return Task.FromResult(removed);
        });
    }

    public Task<LockState> GetStateAsync() => store.RunAsync(Task.FromResult);

    public static string NormalizeIp(IPAddress? ip)
    {
        if (ip is null) return "unknown";
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (ip.AddressFamily != AddressFamily.InterNetworkV6 || IPAddress.IsLoopback(ip))
            return ip.ToString();

        // 一個用戶通常有整段 IPv6 /64，只鎖單一位址換一個就能繞過
        var bytes = ip.GetAddressBytes();
        Array.Clear(bytes, 8, 8);
        return new IPAddress(bytes) + "/64";
    }

    private static string NormalizeIp(string value) =>
        IPAddress.TryParse(value.Trim().Split('/')[0], out var ip) ? NormalizeIp(ip) : value.Trim();

    // 全形半形、大小寫視為同一帳號；SQL Server 常見的中文定序也是如此，否則換個寫法就能繞過
    private static string NormalizeAccount(string name) =>
        name.Normalize(NormalizationForm.FormKC).Trim().ToUpperInvariant();

    private int GetWaitSeconds(LockState state, string account, string ip, DateTimeOffset now)
    {
        if (!_options.ProgressiveDelay) return 0;
        var mine = state.Failures
            .Where(x => x.CountsForAccount && x.Account == account && x.Ip == ip).ToList();
        if (mine.Count < 3) return 0;
        var delay = Math.Min(5 * Math.Pow(2, Math.Min(mine.Count - 3, 20)), 15 * 60);
        return (int)Math.Ceiling(Math.Max(0, (mine.Max(x => x.Time).AddSeconds(delay) - now).TotalSeconds));
    }

    private static void AddLock(
        LockState state, LockKind kind, string value, string related, DateTimeOffset now)
    {
        if (state.IsLocked(kind, value)) return;
        state.Locks.Add(new LockRecord(kind, value, related, now));
        AddAudit(state, "鎖定", kind, value, "系統");
    }

    private static void AddAudit(LockState state, string action, LockKind kind, string value, string by)
    {
        state.Audit.Add(new AuditRecord(DateTimeOffset.UtcNow, action, kind, value, by));
        if (state.Audit.Count > 1000) state.Audit.RemoveAt(0);
    }

    private static void RemoveUnused(LockState state) =>
        state.Failures.RemoveAll(x => !x.CountsForAccount && !x.CountsForIp);
}
