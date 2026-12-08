namespace AccountLockDemo;

public class LoginLockOptions
{
    /// <summary>允許的錯誤次數。10 代表第 11 次錯誤時鎖定。</summary>
    public int MaxFailures { get; set; } = 10;

    /// <summary>IP 只累計最近幾小時的錯誤（帳號則累計到登入成功為止，最長 90 天）。</summary>
    public int IpFailureWindowHours { get; set; } = 24;

    /// <summary>鎖定前是否也要越等越久：第 3 次錯誤起等 5、10、20 秒…最長 15 分鐘。</summary>
    public bool ProgressiveDelay { get; set; }

    /// <summary>顯示在登入頁的客服電話。</summary>
    public string SupportPhone { get; set; } = "";

    /// <summary>不鎖定的 IP，例如公司共用的對外 IP。帳號仍然會鎖。</summary>
    public string[] NeverLockIps { get; set; } = [];
}
