<#
 NetControl acceptance-test helper (safe: never touches system executables).

 It makes a COPY of powershell.exe at C:\Temp\nc\ncclient.exe - that copy is the application you
 block in NetControl. A normal powershell.exe runs a loopback echo server on 127.0.0.1:18080.

 Usage (three windows, no admin needed):
   .\Test-NetControl.ps1 -Role setup     # creates the copy
   .\Test-NetControl.ps1 -Role server    # window 1: echo server
   .\Test-NetControl.ps1 -Role client    # window 2: runs as ncclient.exe, pings the server every second

 Expected while using NetControl:
   * ncclient.exe appears in Applications with the path C:\Temp\nc\ncclient.exe and an ESTABLISHED socket to 127.0.0.1:18080
   * Block   -> client prints FAIL immediately (existing connection reset) and keeps failing to reconnect
   * Unblock -> client prints CONNECTED / OK again
#>
param([ValidateSet('setup','server','client')][string]$Role = 'setup')
$dir = 'C:\Temp\nc'
$port = 18080

switch ($Role) {
  'setup' {
    New-Item -ItemType Directory -Force $dir | Out-Null
    Copy-Item "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" "$dir\ncclient.exe" -Force
    Copy-Item $PSCommandPath "$dir\Test-NetControl.ps1" -Force
    Write-Host "Created $dir\ncclient.exe. Next: -Role server (normal PowerShell), then -Role client."
  }
  'server' {
    $l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $port); $l.Start()
    Write-Host "Echo server on 127.0.0.1:$port (Ctrl+C to stop)"
    while ($true) {
      $c = $l.AcceptTcpClient(); Write-Host "$(Get-Date -f T) client connected"
      try {
        $s = $c.GetStream(); $r = [IO.StreamReader]::new($s); $w = [IO.StreamWriter]::new($s); $w.AutoFlush = $true
        while ($null -ne ($line = $r.ReadLine())) { $w.WriteLine($line) }
      } catch { Write-Host "$(Get-Date -f T) client error: $($_.Exception.Message)" }
      Write-Host "$(Get-Date -f T) client disconnected"; $c.Close()
    }
  }
  'client' {
    if (-not (Test-Path "$dir\ncclient.exe")) { throw "Run -Role setup first." }
    # Re-launch this very script inside the copied executable so NetControl sees ncclient.exe.
    if ((Get-Process -Id $PID).Path -ne "$dir\ncclient.exe") {
      & "$dir\ncclient.exe" -NoProfile -ExecutionPolicy Bypass -File "$dir\Test-NetControl.ps1" -Role client
      return
    }
    while ($true) {
      try {
        $c = [Net.Sockets.TcpClient]::new(); $c.Connect('127.0.0.1', $port)
        $s = $c.GetStream(); $w = [IO.StreamWriter]::new($s); $r = [IO.StreamReader]::new($s); $w.AutoFlush = $true
        Write-Host "$(Get-Date -f T) CONNECTED (pid $PID)"
        while ($true) {
          $w.WriteLine('ping'); $line = $r.ReadLine()
          if ($null -eq $line) { throw 'connection closed' }
          Write-Host "$(Get-Date -f T) OK"; Start-Sleep 1
        }
      } catch { Write-Host "$(Get-Date -f T) FAIL: $($_.Exception.InnerException.Message)$($_.Exception.Message)"; Start-Sleep 1 }
    }
  }
}
