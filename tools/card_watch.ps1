# Watches for the VIRULE Client's lifecycle card (window class ViruleClientResultWindow,
# visible) for N seconds and prints "seen=<0|1> last=<0|1>": whether it was ever visible,
# and whether it is visible at the end. EnumWindows, because FindWindow is unreliable for
# this class (the 2026-09-05 card-watcher finding). Used by client_requirement_test.mjs.
param([int]$Seconds = 8)
Add-Type @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class CardWatch {
  delegate bool EnumProc(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc f, IntPtr l);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr h, StringBuilder s, int n);
  public static bool Visible() {
    bool found = false;
    EnumWindows((h, l) => {
      if (!IsWindowVisible(h)) return true;
      var s = new StringBuilder(64); GetClassName(h, s, 64);
      if (s.ToString() == "ViruleClientResultWindow") { found = true; return false; }
      return true;
    }, IntPtr.Zero);
    return found;
  }
}
"@
$seen = 0; $last = 0
$deadline = (Get-Date).AddSeconds($Seconds)
while ((Get-Date) -lt $deadline) {
  $last = [int][CardWatch]::Visible()
  if ($last -eq 1) { $seen = 1 }
  Start-Sleep -Milliseconds 50
}
"seen=$seen last=$last"
