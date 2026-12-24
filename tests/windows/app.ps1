# Uses the Windows app on a throwaway machine: the icon by the clock, its menu,
# the proxy, closing the window and restarting the taskbar.
#   powershell -File tests/windows/app.ps1 <SplitHello.exe> <folder>
param([string]$exe, [string]$out)
if (-not $env:GITHUB_ACTIONS) { Write-Error 'Only for a GitHub Actions machine.'; exit 2 }
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms, System.Drawing
Add-Type -ReferencedAssemblies System.Drawing @'
using System; using System.Drawing; using System.Runtime.InteropServices; using System.Text;
public static class Win {
  [StructLayout(LayoutKind.Sequential)] public struct Id { public int Size; public IntPtr Window; public int Uid; public Guid Guid; }
  [StructLayout(LayoutKind.Sequential)] public struct Rect { public int Left, Top, Right, Bottom; }
  [DllImport("shell32.dll")] static extern int Shell_NotifyIconGetRect(ref Id id, out Rect rect);
  public delegate bool Each(IntPtr window, IntPtr data);
  [DllImport("user32.dll")] static extern bool EnumWindows(Each each, IntPtr data);
  [DllImport("user32.dll")] static extern int GetWindowThreadProcessId(IntPtr window, out int process);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
  [DllImport("user32.dll")] static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] static extern void SetCursorPos(int x, int y);
  [DllImport("user32.dll")] static extern void mouse_event(uint what, int x, int y, int data, IntPtr extra);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr window, StringBuilder text, int size);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr FindWindow(string kind, string text);
  [DllImport("user32.dll")] static extern IntPtr SendMessage(IntPtr window, uint message, IntPtr a, IntPtr b);
  [DllImport("user32.dll")] static extern int GetMenuItemCount(IntPtr menu);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetMenuString(IntPtr menu, uint item, StringBuilder text, int size, uint flags);
  [DllImport("user32.dll")] static extern bool GetMenuItemRect(IntPtr window, IntPtr menu, uint item, out Rect rect);
  // The items of the menu that is open: "text|x|y" of their middles.
  public static string[] Menu() {
    var window = FindWindow("#32768", null); if (window == IntPtr.Zero) return new string[0];
    var menu = SendMessage(window, 0x1E1, IntPtr.Zero, IntPtr.Zero); var items = new string[Math.Max(0, GetMenuItemCount(menu))];
    for (uint i = 0; i < items.Length; i++) { var text = new StringBuilder(99); Rect r; GetMenuString(menu, i, text, 99, 0x400); GetMenuItemRect(IntPtr.Zero, menu, i, out r);
      items[i] = text.ToString().Replace("&", "") + "|" + (r.Left + r.Right) / 2 + "|" + (r.Top + r.Bottom) / 2; }
    return items; }
  [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr window, uint message, IntPtr a, IntPtr b);
  static Win() { SetProcessDPIAware(); }
  // The icon's place on the screen, if the app has one.
  public static string Icon(int process) {
    string found = null;
    EnumWindows((window, _) => { int owner; GetWindowThreadProcessId(window, out owner);
      if (owner == process) { var id = new Id { Size = Marshal.SizeOf(typeof(Id)), Window = window, Uid = 1 }; Rect r;
        if (Shell_NotifyIconGetRect(ref id, out r) == 0) { found = r.Left + " " + r.Top + " " + r.Right + " " + r.Bottom; return false; } }
      return true; }, IntPtr.Zero);
    return found; }
  // The app's window, if it is on the screen.
  public static IntPtr Window(int process, bool hidden) {
    IntPtr found = IntPtr.Zero;
    EnumWindows((window, _) => { int owner; GetWindowThreadProcessId(window, out owner); var text = new StringBuilder(99); GetWindowText(window, text, 99);
      if (owner == process && text.ToString() == "SplitHello" && (hidden || IsWindowVisible(window))) { found = window; return false; } return true; }, IntPtr.Zero);
    return found; }
  public static void Point(int x, int y) { SetCursorPos(x - 3, y); System.Threading.Thread.Sleep(200); SetCursorPos(x, y); }
  public static void Click(int x, int y, bool right) {
    SetCursorPos(x, y); System.Threading.Thread.Sleep(150);
    mouse_event(right ? 8u : 2u, 0, 0, 0, IntPtr.Zero); System.Threading.Thread.Sleep(60); mouse_event(right ? 16u : 4u, 0, 0, 0, IntPtr.Zero); }
}
'@
$script:failed = 0
$here = Split-Path $MyInvocation.MyCommand.Path
New-Item -ItemType Directory -Force $out | Out-Null
$root = [Windows.Automation.AutomationElement]::RootElement
$all = [Windows.Automation.Condition]::TrueCondition

function Check($what, $good) { if ($good) { Write-Host "PASS $what" } else { Write-Host "FAIL $what"; $script:failed = 1 } }
function Within($seconds, [scriptblock]$test) {
  $end = (Get-Date).AddSeconds($seconds)
  while ($true) {
    try { if (& $test) { return $true } } catch { }
    if ((Get-Date) -gt $end) { return $false }
    Start-Sleep -Milliseconds 300
  }
}
function Photo($name) {
  $area = [Windows.Forms.SystemInformation]::VirtualScreen
  $picture = New-Object Drawing.Bitmap $area.Width, $area.Height
  try { [Drawing.Graphics]::FromImage($picture).CopyFromScreen($area.Location, [Drawing.Point]::Empty, $area.Size); $picture.Save("$out\$name.png") } catch { Write-Host "no screenshot: $_" }
}
function Shown { [Win]::Window($app.Id, $false) -ne [IntPtr]::Zero }
function Find($text) {
  $window = [Win]::Window($app.Id, $false)
  if ($window -eq [IntPtr]::Zero) { return $null }
  [Windows.Automation.AutomationElement]::FromHandle($window).FindAll('Descendants', $all) | Where-Object { $_.Current.Name -ceq $text } | Select-Object -Last 1
}
function Press($text) {
  $found = Find $text
  if (-not $found) { Write-Host "no '$text' to press"; return }
  $at = $found.Current.BoundingRectangle
  [Win]::Click($at.X + $at.Width / 2, $at.Y + $at.Height / 2, $false)
}
# Presses the switch wherever it is: it moves as the text below it changes.
function Toggle { (Find 'Open blocked sites').GetCurrentPattern([Windows.Automation.TogglePattern]::Pattern).Toggle() }
# What shows when the pointer rests on the icon: its name to screen readers.
function Tray {
  $name = New-Object Windows.Automation.PropertyCondition ([Windows.Automation.AutomationElement]::ControlTypeProperty), ([Windows.Automation.ControlType]::Button)
  # The place behind the arrow can keep an old copy, so the taskbar goes first.
  $bars = $root.FindAll('Children', $all) | Where-Object { $_.Current.ClassName -match 'TrayWnd|Overflow' } | Sort-Object { $_.Current.ClassName -notmatch 'TrayWnd' }
  foreach ($bar in $bars) {
    foreach ($button in $bar.FindAll('Descendants', $name)) { if ($button.Current.Name -like 'SplitHello:*') { return $button } }
  }
}
# Its name can start with what it said first, so only the last part counts.
function Now { ($n = (Tray).Current.Name).Substring($n.LastIndexOf('SplitHello:')) }
function Says($text) { (Now).StartsWith($text) }
function Middle { $r = (Tray).Current.BoundingRectangle; return [int]($r.X + $r.Width / 2), [int]($r.Y + $r.Height / 2) }
function Pick($text, $picture) {
  if (-not (Tray)) { Write-Host 'no icon to click'; return }
  $at = Middle; [Win]::Click($at[0], $at[1], $true); Start-Sleep 1
  if ($picture) { Photo $picture }
  $items = [Win]::Menu()
  $item = $items | Where-Object { $_.Split('|')[0] -ceq $text } | Select-Object -First 1
  if (-not $item) { Write-Host "no '$text' in: $($items -join ', ')"; [Windows.Forms.SendKeys]::SendWait('{ESC}'); return }
  $at = $item.Split('|'); [Win]::Click([int]$at[1], [int]$at[2], $false); Start-Sleep -Milliseconds 500
}
function Port { if ((Now) -match '127\.0\.0\.1:(\d+)') { $Matches[1] } }
function Opens($url, $text) { ((curl.exe -sL -m 30 -x "http://127.0.0.1:$(Port)" $url) -join "`n") -match $text }
function Load { python "$here\..\load.py" (Port) | Out-Host; $LASTEXITCODE -eq 0 }
# Windows 11 keeps a new icon behind the arrow by the clock.
function Promote {
  Get-ChildItem 'HKCU:\Control Panel\NotifyIconSettings' -ErrorAction SilentlyContinue |
    Where-Object { $_.GetValue('ExecutablePath') -like '*SplitHello*' } | ForEach-Object { Set-ItemProperty $_.PSPath IsPromoted 1 -Type DWord }
}

Write-Host '== Open the app'
$app = Start-Process $exe -PassThru
$opened = Within 60 { Find 'Off' }
Check 'the window opens' $opened
if (-not $opened -and (Shown)) { [Windows.Automation.AutomationElement]::FromHandle([Win]::Window($app.Id, $false)).FindAll('Descendants', $all) | ForEach-Object { Write-Host "    $($_.Current.ControlType.ProgrammaticName) '$($_.Current.Name)'" } }
Check 'it has an icon by the clock' (Within 20 { [Win]::Icon($app.Id) })
Write-Host "icon at $([Win]::Icon($app.Id))"
Promote; Start-Sleep 3; Photo '1-off'
$seen = Within 20 { Says 'SplitHello: Off' }
Check 'the icon says Off' $seen
if (-not $seen) {
  foreach ($bar in $root.FindAll('Children', $all)) {
    Write-Host "[$($bar.Current.ClassName)] $($bar.Current.Name)"
    if ($bar.Current.ClassName -match 'Tray|Overflow|Shell') { $bar.FindAll('Descendants', $all) | ForEach-Object { Write-Host "    $($_.Current.ControlType.ProgrammaticName) '$($_.Current.Name)'" } }
  }
  Get-Process explorer -ErrorAction SilentlyContinue | Out-Host
}

Write-Host '== Switch on'
Press 'Open blocked sites'
Check 'the app says On' (Within 20 { Find 'On' })
Check 'the icon says On' (Within 10 { Says 'SplitHello: On' })
if (Tray) { Write-Host ((Tray).Current.Name -replace "`n", ' | ') }
$at = Middle; [Win]::Point($at[0], $at[1]); Start-Sleep 2; Photo '2-on'
Check 'Wikipedia opens' (Opens 'https://www.wikipedia.org/' 'Wikipedia')

Write-Host '== Close the window'
[Win]::PostMessage([Win]::Window($app.Id, $false), 0x10, 0, 0) | Out-Null
Check 'the window is gone' (Within 10 { -not (Shown) })
Start-Sleep 2; Photo '3-closed'
Check 'the app stays' (-not $app.HasExited)
Check 'the icon still says On' (Says 'SplitHello: On')
Check '3000 requests get through' (Load)
$app.Refresh(); $memory = $app.PrivateMemorySize64; $handles = $app.HandleCount
foreach ($i in 1..4) { Check 'so do 3000 more' (Load) }
Start-Sleep 3; $app.Refresh()
Write-Host "memory $([int]($memory / 1KB)) then $([int]($app.PrivateMemorySize64 / 1KB)) KB, handles $handles then $($app.HandleCount)"
Check 'it does not grow' ($app.PrivateMemorySize64 - $memory -lt 20MB)
Check 'it leaves nothing open' ($app.HandleCount - $handles -lt 100)
if (Tray) { $at = Middle; [Win]::Click($at[0], $at[1], $false) }
Check 'a click on the icon opens the window' (Within 10 { Shown })
[Win]::PostMessage([Win]::Window($app.Id, $false), 0x10, 0, 0) | Out-Null; Start-Sleep 1
$second = Start-Process $exe -PassThru
Check 'opening the app again shows the window' (Within 15 { Shown })
Check 'and leaves one app running' (Within 15 { $second.HasExited -and -not $app.HasExited })

Write-Host '== The icon menu'
$used = Port
Pick 'Turn Off' '4-menu'
Check 'it turns off' (Within 10 { Says 'SplitHello: Off' })
$at = Middle; [Win]::Point($at[0], $at[1]); Start-Sleep 2; Photo '4-off'; Write-Host (Tray).Current.Name
curl.exe -s -m 5 -x "http://127.0.0.1:$used" http://example.com/ | Out-Null
Check 'the proxy is gone' ($LASTEXITCODE -ne 0)
Pick 'Turn On'
Check 'it turns on' (Within 10 { Says 'SplitHello: On' })

Write-Host '== Many quick presses'
foreach ($i in 1..21) { Toggle; Start-Sleep -Milliseconds 100 }
Check 'it ends up off' (Within 30 { Says 'SplitHello: Off' })
Start-Sleep 3
Check 'and stays off' ((Says 'SplitHello: Off') -and (Find 'Off'))
Press 'Open blocked sites'
Check 'it turns on again' (Within 20 { Says 'SplitHello: On' })
Check 'Wikipedia opens' (Opens 'https://www.wikipedia.org/' 'Wikipedia')

Write-Host '== The taskbar restarts'
Stop-Process -Name explorer -Force; Start-Sleep 3
if (-not (Get-Process explorer -ErrorAction SilentlyContinue)) { Start-Process explorer.exe }
Check 'the icon comes back' (Within 60 { Says 'SplitHello: On' })
Photo '5-taskbar'

Write-Host '== Quit and crash'
Pick 'Quit SplitHello'
Check 'the menu quits it' (Within 20 { $app.HasExited })
$app = Start-Process $exe -PassThru
Check 'it opens again' (Within 40 { Find 'Off' })
Press 'Open blocked sites'
Check 'it turns on' (Within 20 { Find 'On' })
Stop-Process -Id $app.Id -Force; Start-Sleep 1
$app = Start-Process $exe -PassThru
Check 'it opens after a crash' (Within 40 { Find 'Off' })
[Win]::PostMessage([Win]::Window($app.Id, $false), 0x10, 0, 0) | Out-Null
Check 'closing the window while off ends it' (Within 20 { $app.HasExited })
if (-not $app.HasExited) { Stop-Process -Id $app.Id -Force }
Get-ChildItem $env:LOCALAPPDATA, $env:APPDATA -Recurse -Filter bypass.log -ErrorAction SilentlyContinue | Copy-Item -Destination $out
exit $script:failed
