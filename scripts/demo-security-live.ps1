<#
.SYNOPSIS
    HV Travel — 1-Click Live Security Attack Demo Runner (cho buoi bao ve / trinh chieu).
.DESCRIPTION
    Ban 10 don kiem thu tan cong thuc te vao he thong HV Travel (mac dinh https://hvtravel.qv205.site)
    nhung KHONG tu khoa IP cua may trinh chieu (giu WAF strikes < 5).
    Sau khi chay xong, mo /admin/security de xem toan bo log chan tan cong kem Hash Chain.
.EXAMPLE
    npm.cmd run demo:security
    .\scripts\demo-security-live.ps1 -BaseUrl "http://127.0.0.1:3000"
    .\scripts\demo-security-live.ps1 -BaseUrl "http://127.0.0.1:3000" -IncludeHoneypot
#>
[CmdletBinding()]
param(
    [string]$BaseUrl = "https://hvtravel.qv205.site",
    [switch]$IncludeHoneypot
)

$ErrorActionPreference = "Continue"
$BaseUrl = $BaseUrl.TrimEnd('/')
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$results = New-Object System.Collections.Generic.List[object]

function Invoke-RawHttp {
    param(
        [string]$Method = "GET",
        [string]$Url,
        [hashtable]$Headers = @{},
        [string]$Body = $null,
        [string]$ContentType = $null
    )
    try {
        $req = [System.Net.HttpWebRequest]::Create($Url)
        $req.Method = $Method
        $req.AllowAutoRedirect = $false
        $req.Timeout = 10000
        $req.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) HVTravelDemo/1.0"
        foreach ($k in $Headers.Keys) {
            if ($k -ieq "User-Agent") { $req.UserAgent = $Headers[$k] }
            elseif ($k -ieq "Accept") { $req.Accept = $Headers[$k] }
            else { $req.Headers.Add($k, $Headers[$k]) }
        }
        if ($ContentType) { $req.ContentType = $ContentType }
        if ($null -ne $Body) {
            $bytes = [System.Text.Encoding]::UTF8.GetBytes($Body)
            $req.ContentLength = $bytes.Length
            $stream = $req.GetRequestStream()
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Close()
        }
        $resp = $req.GetResponse()
        $status = [int]$resp.StatusCode
        $reader = New-Object System.IO.StreamReader($resp.GetResponseStream())
        $text = $reader.ReadToEnd()
        $hdrs = $resp.Headers
        $resp.Close()
        return @{ Status = $status; Body = $text; Headers = $hdrs; Error = $null }
    } catch [System.Net.WebException] {
        if ($_.Exception.Response) {
            $resp = $_.Exception.Response
            $status = [int]$resp.StatusCode
            $reader = New-Object System.IO.StreamReader($resp.GetResponseStream())
            $text = $reader.ReadToEnd()
            $hdrs = $resp.Headers
            $resp.Close()
            return @{ Status = $status; Body = $text; Headers = $hdrs; Error = $null }
        }
        return @{ Status = 0; Body = ""; Headers = $null; Error = $_.Exception.Message }
    }
}

function Add-Result {
    param([string]$Index, [string]$Name, [bool]$Passed, [string]$Detail)
    $results.Add([pscustomobject]@{ Id = $Index; Test = $Name; Pass = $Passed; Detail = $Detail })
    $badge = if ($Passed) { "[BLOCKED / PASS]" } else { "[FAIL]" }
    $color = if ($Passed) { "Green" } else { "Red" }
    Write-Host ("  {0,-6} {1,-17} {2}" -f $Index, $badge, $Name) -ForegroundColor $color
    Write-Host ("         -> {0}" -f $Detail) -ForegroundColor DarkGray
}

Write-Host ""
Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host "  HV TRAVEL — LIVE SECURITY DEFENSE DEMO (OWASP Top 10 & Zero-Trust)" -ForegroundColor Cyan
Write-Host "  Target: $BaseUrl" -ForegroundColor Yellow
Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host ""

# 1. HTTP Security Headers + Nonce CSP + HSTS
$r1 = Invoke-RawHttp -Url "$BaseUrl/"
$csp = if ($r1.Headers) { $r1.Headers["Content-Security-Policy"] } else { "" }
$hsts = if ($r1.Headers) { $r1.Headers["Strict-Transport-Security"] } else { "" }
$perm = if ($r1.Headers) { $r1.Headers["Permissions-Policy"] } else { "" }
$robots = if ($r1.Headers) { $r1.Headers["X-Robots-Tag"] } else { "" }
$hasNonceCsp = ($csp -match "'nonce-") -and ($csp -match "script-src-attr 'none'") -and ($csp -match "report-uri /api/security/csp-report")
$p1 = ($r1.Status -eq 200) -and $hasNonceCsp -and ($hsts -match "preload") -and ([string]::IsNullOrEmpty($perm) -eq $false)
Add-Result "01/10" "HTTP Security Headers (Nonce CSP + HSTS Preload + Permissions)" $p1 "HTTP $($r1.Status) | Nonce CSP=$hasNonceCsp | HSTS Preload=$($hsts -match 'preload') | X-Robots-Tag=$robots"

# 2. WAF SQL Injection
$r2 = Invoke-RawHttp -Url "$BaseUrl/tours?search=%27%20OR%201%3D1--"
Add-Result "02/10" "WAF — Chan tan cong SQL Injection (' OR 1=1--)" ($r2.Status -eq 403) "HTTP $($r2.Status) (Ky vong 403 Blocked — da ghi vao AuditLogs)"

# 3. WAF XSS Payload
$r3 = Invoke-RawHttp -Url "$BaseUrl/tours?search=%3Cscript%3Ealert(1)%3C/script%3E"
Add-Result "03/10" "WAF — Chan tan cong XSS (<script>alert(1)</script>)" ($r3.Status -eq 403) "HTTP $($r3.Status) (Ky vong 403 Blocked — da ghi vao AuditLogs)"

# 4. WAF Sensitive File Probe (/.env)
$r4 = Invoke-RawHttp -Url "$BaseUrl/.env"
Add-Result "04/10" "WAF — Chan quet file nhay cam (/.env)" ($r4.Status -eq 403) "HTTP $($r4.Status) (Ky vong 403 Blocked — tranh ro ri khoa bi mat)"

# 5. Anti-AI-Scraper & Scanner UA Guard
$r5 = Invoke-RawHttp -Url "$BaseUrl/" -Headers @{ "User-Agent" = "GPTBot/1.0 (sqlmap-probe)" }
Add-Result "05/10" "Anti-Bot — Chan AI Scraper & Scanner (GPTBot / sqlmap)" ($r5.Status -eq 403) "HTTP $($r5.Status) (Ky vong 403 Forbidden)"

# 6. Anti-Scraping IP-bound API Token
$r6 = Invoke-RawHttp -Url "$BaseUrl/api/tours"
Add-Result "06/10" "Anti-Scraping API — Chan crawl /api/tours thieu X-HV-Client" ($r6.Status -eq 401) "HTTP $($r6.Status) | Body: $($r6.Body.Substring(0, [Math]::Min(90, $r6.Body.Length)))"

# 7. Anti-CSRF on state-changing POST
$r7 = Invoke-RawHttp -Method "POST" -Url "$BaseUrl/auth/login" -ContentType "application/x-www-form-urlencoded" -Body "email=victim@hvtravel.vn&password=123"
Add-Result "07/10" "Anti-CSRF — Chan gia mao POST /auth/login thieu token _csrf" ($r7.Status -eq 403) "HTTP $($r7.Status) (Double-submit HMAC CSRF tu choi)"

# 8. Oversized Payload DoS Guard (> 100KB on public route)
$bigBody = "x=" + ("A" * 125000)
$r8 = Invoke-RawHttp -Method "POST" -Url "$BaseUrl/api/ping" -ContentType "application/x-www-form-urlencoded" -Body $bigBody
Add-Result "08/10" "Chong Payload DoS — Chan request public > 100KB" ($r8.Status -eq 413) "HTTP $($r8.Status) (Ky vong 413 Payload Too Large)"

# 9. Payment Webhook Forged HMAC Signature (ZaloPay IPN)
$forgedIpn = '{"data":"{\"app_trans_id\":\"261209_HVFAKE\",\"amount\":1000}","mac":"0000000000000000000000000000000000000000000000000000000000000000","type":1}'
$r9 = Invoke-RawHttp -Method "POST" -Url "$BaseUrl/api/payments/zalopay-callback" -ContentType "application/json" -Body $forgedIpn
$p9 = ($r9.Status -eq 200) -and ($r9.Body -match '"return_code"\s*:\s*-1')
Add-Result "09/10" "Bao mat Thanh toan — Tu choi ZaloPay IPN gia mao chu ky HMAC" $p9 "HTTP $($r9.Status) | Body: $($r9.Body)"

# 10. Anti-IDOR on E-Ticket + RFC 9116 security.txt
$r10a = Invoke-RawHttp -Url "$BaseUrl/booking/eticket/000000000000000000000001"
$r10b = Invoke-RawHttp -Url "$BaseUrl/.well-known/security.txt"
$p10 = ($r10a.Status -eq 403) -and ($r10b.Status -eq 200) -and ($r10b.Body -match "Contact:")
Add-Result "10/10" "Chong IDOR Ve dien tu (403) & RFC 9116 security.txt (200)" $p10 "E-Ticket IDOR HTTP $($r10a.Status) | /.well-known/security.txt HTTP $($r10b.Status)"

if ($IncludeHoneypot) {
    Write-Host ""
    Write-Host "  [BONUS] Dang kich hoat Honeypot Trap (/hv-internal/catalog-export)..." -ForegroundColor Magenta
    $rh = Invoke-RawHttp -Url "$BaseUrl/hv-internal/catalog-export"
    Add-Result "BONUS" "Honeypot Anti-Scraper Trap (Ghi Critical & Auto-Ban non-loopback IP)" ($rh.Status -eq 404) "HTTP $($rh.Status) — Kiem tra muc BlockedIps & AuditLogs trong /admin/security"
}

$passedCount = ($results | Where-Object { $_.Pass }).Count
$totalCount = $results.Count
Write-Host ""
Write-Host "========================================================================" -ForegroundColor Cyan
if ($passedCount -eq $totalCount) {
    Write-Host "  KET QUA DEMO: $passedCount / $totalCount LOP PHONG THU HOAT DONG HOAN HAO!" -ForegroundColor Green
} else {
    Write-Host "  KET QUA DEMO: $passedCount / $totalCount dat (kiem tra cac dong [FAIL] phia tren)." -ForegroundColor Yellow
}
Write-Host "  Buoc tiep theo khi trinh chieu:" -ForegroundColor White
Write-Host "   1) Mo $BaseUrl/admin/security -> F5 de thay log chan tan cong + ma Hash Chain #seq." -ForegroundColor Gray
Write-Host "   2) Bam 'Kiem tra toan ven (HMAC + Hash Chain)' de chung minh log khong bi sua/xoa." -ForegroundColor Gray
Write-Host "   3) Mo $BaseUrl/admin/verify-ticket de test sua 1 ky tu QR ve dien tu -> bao do GIA MAO." -ForegroundColor Gray
Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host ""
