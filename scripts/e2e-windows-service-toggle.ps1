param(
  [string]$AppExe,
  [string]$ArtifactRoot
)

$ErrorActionPreference = "Stop"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..")
if (!$ArtifactRoot) {
  $ArtifactRoot = Join-Path $Root "artifacts\windows-service-toggle"
}
if (!$AppExe) {
  $AppExe = Join-Path $Root "windows\NostrVpn.Windows\bin\Debug\net8.0-windows\NostrVpn.Windows.exe"
}
$DataDir = Join-Path $ArtifactRoot "app-data"
$Process = $null
$ElevationProcess = $null
$ConsentReceipt = Join-Path $ArtifactRoot "consent-observed.json"

Set-Location $Root

if (Get-Service NvpnService -ErrorAction SilentlyContinue) {
  throw "Windows service-toggle E2E requires nvpn to be absent so it cannot disturb an installed service"
}

New-Item -ItemType Directory -Force -Path $ArtifactRoot | Out-Null
Remove-Item -LiteralPath $ConsentReceipt -Force -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $DataDir
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
if (!(Test-Path $AppExe)) {
  throw "Windows app executable not found: $AppExe"
}

Get-Process -Name NostrVpn.Windows -ErrorAction SilentlyContinue |
  Stop-Process -Force -ErrorAction SilentlyContinue
$env:NVPN_APP_DATA_DIR = $DataDir
$Dotnet = Get-Command dotnet -ErrorAction Stop
$env:DOTNET_ROOT = Split-Path -Parent $Dotnet.Source
$Process = Start-Process -FilePath $AppExe -PassThru

try {
  $WindowDeadline = (Get-Date).AddSeconds(20)
  while ((Get-Date) -lt $WindowDeadline) {
    Start-Sleep -Milliseconds 200
    $Process.Refresh()
    if ($Process.HasExited) {
      throw "Windows app exited before the VPN toggle could be invoked"
    }
    if ($Process.MainWindowHandle -ne 0) {
      break
    }
  }
  if ($Process.MainWindowHandle -eq 0) {
    throw "Windows app did not create its main window"
  }

  Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class NvpnServiceToggleInput {
  [StructLayout(LayoutKind.Sequential)]
  public struct Rect {
    public int Left;
    public int Top;
    public int Right;
    public int Bottom;
  }
  [DllImport("user32.dll")]
  public static extern bool GetWindowRect(IntPtr handle, out Rect rect);
  [DllImport("user32.dll")]
  public static extern bool SetForegroundWindow(IntPtr handle);
  [DllImport("user32.dll")]
  public static extern bool ShowWindow(IntPtr handle, int cmdShow);
  [DllImport("user32.dll")]
  public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")]
  public static extern uint GetWindowThreadProcessId(IntPtr handle, out uint pid);
  [DllImport("kernel32.dll")]
  public static extern uint SetThreadExecutionState(uint flags);
}
'@
  if ([NvpnServiceToggleInput]::SetThreadExecutionState(2147483651) -eq 0) {
    throw "could not hold the interactive display for visible UI evidence"
  }
  $Process.WaitForInputIdle(10000) | Out-Null
  Start-Sleep -Milliseconds 750
  $WindowRect = [NvpnServiceToggleInput+Rect]::new()
  if (![NvpnServiceToggleInput]::GetWindowRect($Process.MainWindowHandle, [ref]$WindowRect)) {
    throw "could not read the real WPF window geometry"
  }
  Write-Host (
    "WPF window rect: left={0} top={1} right={2} bottom={3}" -f
    $WindowRect.Left,
    $WindowRect.Top,
    $WindowRect.Right,
    $WindowRect.Bottom
  )
  Add-Type -AssemblyName UIAutomationClient
  Add-Type -AssemblyName UIAutomationTypes
  Add-Type -ReferencedAssemblies @(
    [System.Windows.Automation.AutomationElement].Assembly.Location,
    [System.Windows.Automation.AutomationPattern].Assembly.Location
  ) -TypeDefinition @'
using System;
using System.Threading;
using System.Windows.Automation;
public static class NvpnServiceToggleInvoke {
  public static volatile string Error;
  public static void Start(InvokePattern pattern) {
    var thread = new Thread(() => {
      try { pattern.Invoke(); }
      catch (Exception error) { Error = error.ToString(); }
    });
    thread.IsBackground = true;
    thread.SetApartmentState(ApartmentState.MTA);
    thread.Start();
  }
}
'@
  $Window = [System.Windows.Automation.AutomationElement]::FromHandle($Process.MainWindowHandle)
  $ButtonCondition = [System.Windows.Automation.PropertyCondition]::new(
    [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
    [System.Windows.Automation.ControlType]::Button
  )
  $Buttons = $Window.FindAll(
    [System.Windows.Automation.TreeScope]::Descendants,
    $ButtonCondition
  )
  $Toggle = $null
  foreach ($Button in $Buttons) {
    if ($Button.Current.Name -eq "Off") {
      $Toggle = $Button
      break
    }
  }
  if (!$Toggle) {
    $ButtonNames = @($Buttons | ForEach-Object { $_.Current.Name }) -join ", "
    throw "Windows VPN toggle button was not found after input idle; buttons: $ButtonNames"
  }
  if (!$Toggle.Current.IsEnabled) {
    throw "Windows VPN toggle is disabled with no network while the supported service is missing"
  }
  $ForegroundReady = $false
  for ($FocusAttempt = 1; $FocusAttempt -le 15; $FocusAttempt++) {
    [NvpnServiceToggleInput]::ShowWindow($Process.MainWindowHandle, 9) | Out-Null
    [NvpnServiceToggleInput]::SetForegroundWindow($Process.MainWindowHandle) | Out-Null
    Start-Sleep -Milliseconds 250
    $FgHwnd = [NvpnServiceToggleInput]::GetForegroundWindow()
    if ($FgHwnd -eq $Process.MainWindowHandle) {
      $ForegroundReady = $true
      break
    }
    if ($FgHwnd -ne [IntPtr]::Zero) {
      [uint32]$FgPid = 0
      [void][NvpnServiceToggleInput]::GetWindowThreadProcessId($FgHwnd, [ref]$FgPid)
      $FgProc = Get-Process -Id $FgPid -ErrorAction SilentlyContinue
      if ($FgProc -and $FgProc.Name -eq "ShellExperienceHost") {
        Stop-Process -Id $FgProc.Id -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 300
      }
    }
  }
  if (!$ForegroundReady) {
    throw "Windows VPN window did not become foreground before invoking its toggle"
  }
  Add-Type -AssemblyName System.Drawing
  $ScreenshotCaptured = $false
  $ScreenshotError = $null
  for ($ScreenshotAttempt = 1; $ScreenshotAttempt -le 20; $ScreenshotAttempt++) {
    $Screenshot = [System.Drawing.Bitmap]::new(
      $WindowRect.Right - $WindowRect.Left,
      $WindowRect.Bottom - $WindowRect.Top
    )
    $ScreenshotGraphics = [System.Drawing.Graphics]::FromImage($Screenshot)
    try {
      $ScreenshotGraphics.CopyFromScreen(
        $WindowRect.Left,
        $WindowRect.Top,
        0,
        0,
        $Screenshot.Size
      )
      $PaintSample = $Screenshot.GetPixel(
        [Math]::Min(50, $Screenshot.Width - 1),
        [Math]::Min(100, $Screenshot.Height - 1)
      )
      if (
        $PaintSample.R -ge 250 -and
        $PaintSample.G -ge 250 -and
        $PaintSample.B -ge 250
      ) {
        throw "the visible WPF content has not painted yet"
      }
      $Screenshot.Save((Join-Path $ArtifactRoot "window.png"))
      $ScreenshotCaptured = $true
      break
    } catch {
      $ScreenshotError = $_
      if ($ScreenshotAttempt -lt 20) {
        Start-Sleep -Milliseconds 250
      }
    } finally {
      $ScreenshotGraphics.Dispose()
      $Screenshot.Dispose()
    }
  }
  if (!$ScreenshotCaptured) {
    throw "could not capture the painted visible WPF window after 20 attempts: $ScreenshotError"
  }
  # Invoke the shipped accessibility control on a dedicated thread: RunAs can
  # block its caller while this observer needs to acknowledge the UAC prompt.
  $ToggleInvoke = $Toggle.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
  [NvpnServiceToggleInvoke]::Start($ToggleInvoke)

  $PromptDeadline = (Get-Date).AddSeconds(20)
  $ConsentObserved = $false
  while ((Get-Date) -lt $PromptDeadline) {
    Start-Sleep -Milliseconds 100
    if ([NvpnServiceToggleInvoke]::Error) {
      throw "Windows VPN toggle invocation failed: $([NvpnServiceToggleInvoke]::Error)"
    }
    $ElevationProcess = Get-CimInstance Win32_Process |
      Where-Object {
        $_.ParentProcessId -eq $Process.Id -and
        $_.Name -ieq "powershell.exe"
      } |
      Select-Object -First 1
    if ($ElevationProcess -and (Get-Process consent -ErrorAction SilentlyContinue)) {
      $ConsentObserved = $true
      @{
        appProcessId = $Process.Id
        elevationProcessId = $ElevationProcess.ProcessId
        observedAtUtc = [DateTime]::UtcNow.ToString("o")
      } | ConvertTo-Json | Set-Content -Encoding utf8 -LiteralPath $ConsentReceipt
      break
    }
  }
  if (!$ConsentObserved) {
    $Window.FindAll(
      [System.Windows.Automation.TreeScope]::Descendants,
      [System.Windows.Automation.Condition]::TrueCondition
    ) | ForEach-Object { $_.Current.Name } |
      Set-Content -Encoding utf8 (Join-Path $ArtifactRoot "prompt-failure-ui.txt")
    throw "VPN toggle did not open a Windows UAC consent prompt"
  }

  # The VM host owns secure-desktop cancellation. Keep the requester alive
  # until its Escape has closed consent, so console input cannot race into the
  # ordinary desktop after this runner tears the prompt down itself.
  $ConsentCloseDeadline = (Get-Date).AddSeconds(20)
  while ((Get-Date) -lt $ConsentCloseDeadline -and (Get-Process consent -ErrorAction SilentlyContinue)) {
    Start-Sleep -Milliseconds 100
  }
  if (Get-Process consent -ErrorAction SilentlyContinue) {
    throw "Windows UAC consent prompt was not cancelled through the VM console"
  }
  Stop-Process -Id $ElevationProcess.ProcessId -Force -ErrorAction SilentlyContinue
  if (Get-Service NvpnService -ErrorAction SilentlyContinue) {
    throw "service-toggle prompt test unexpectedly installed the nvpn service"
  }

  Write-Host "WINDOWS_SERVICE_TOGGLE_UAC_PROMPT_OK"
} finally {
  try {
    [NvpnServiceToggleInput]::SetThreadExecutionState(2147483648) | Out-Null
  } catch {
  }
  if ($ElevationProcess) {
    Stop-Process -Id $ElevationProcess.ProcessId -Force -ErrorAction SilentlyContinue
  }
  if ($Process -and !$Process.HasExited) {
    Stop-Process -Id $Process.Id -Force -ErrorAction SilentlyContinue
  }
}
