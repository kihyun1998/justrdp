# Records what the in-box "Microsoft Print to PDF" driver answers through the Windows API:
#   devmode.bin               the driver's default DEVMODEW, from DocumentPropertiesW
#   device_capabilities.bin   DeviceCapabilitiesW for each capability from 0, which is none, to
#                             DC_MEDIATYPES (35), in order, each laid out as a
#                             TSDEVICE_CAPABILITIES ([MS-RDPEXPS] 2.2.6)
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class Spooler {
    [DllImport("winspool.drv", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern int DeviceCapabilitiesW(string device, IntPtr port, ushort capability, IntPtr output, IntPtr devmode);
    [DllImport("winspool.drv", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool OpenPrinterW(string name, out IntPtr printer, IntPtr defaults);
    [DllImport("winspool.drv", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern int DocumentPropertiesW(IntPtr window, IntPtr printer, string device, IntPtr output, IntPtr input, uint mode);
    [DllImport("winspool.drv", SetLastError = true)]
    public static extern bool ClosePrinter(IntPtr printer);
}
'@
$name = 'Microsoft Print to PDF'
$marshal = [Runtime.InteropServices.Marshal]
$none = [IntPtr]::Zero

$printer = $none
if (-not [Spooler]::OpenPrinterW($name, [ref]$printer, $none)) { throw 'OpenPrinterW failed' }
$size = [Spooler]::DocumentPropertiesW($none, $printer, $name, $none, $none, 0)
$buffer = $marshal::AllocHGlobal($size)
for ($i = 0; $i -lt $size; $i++) { $marshal::WriteByte($buffer, $i, 0) }
$DM_OUT_BUFFER = 2
if ([Spooler]::DocumentPropertiesW($none, $printer, $name, $buffer, $none, $DM_OUT_BUFFER) -ne 1) {
    throw 'DocumentPropertiesW failed'
}
$devmode = New-Object byte[] $size
$marshal::Copy($buffer, $devmode, 0, $size)
$marshal::FreeHGlobal($buffer)
[void][Spooler]::ClosePrinter($printer)
[IO.File]::WriteAllBytes("$PSScriptRoot\devmode.bin", $devmode)

# Bytes of one element, for the capabilities that return an array.
$elements = @{
    2 = 2; 3 = 8; 6 = 2; 12 = 48; 13 = 8; 14 = 128; 16 = 128; 21 = 64; 25 = 64; 29 = 128;
    33 = 4; 34 = 128; 35 = 4
}
$out = New-Object IO.MemoryStream
$writer = New-Object IO.BinaryWriter $out
foreach ($capability in 0..35) {
    $count = [Spooler]::DeviceCapabilitiesW($name, $none, $capability, $none, $none)
    $failure = 0
    if ($count -eq -1) { $failure = $marshal::GetLastWin32Error() }
    $data = New-Object byte[] 0
    if ($count -gt 0 -and $elements.ContainsKey($capability)) {
        $data = New-Object byte[] ($count * $elements[$capability])
        $buffer = $marshal::AllocHGlobal($data.Length)
        for ($i = 0; $i -lt $data.Length; $i++) { $marshal::WriteByte($buffer, $i, 0) }
        $count = [Spooler]::DeviceCapabilitiesW($name, $none, $capability, $buffer, $none)
        $marshal::Copy($buffer, $data, 0, $data.Length)
        $marshal::FreeHGlobal($buffer)
    }
    $writer.Write([int]$count)
    $writer.Write([uint32]$failure)
    $writer.Write([uint16]$data.Length)
    $writer.Write($data)
    $writer.Write([uint16]$data.Length)
    "$capability $count $failure $($data.Length)"
}
[IO.File]::WriteAllBytes("$PSScriptRoot\device_capabilities.bin", $out.ToArray())
