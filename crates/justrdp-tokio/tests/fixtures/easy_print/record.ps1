# Records what the in-box "Microsoft Print to PDF" driver answers through the Windows API:
#   devmode.bin               the driver's default DEVMODEW, from DocumentPropertiesW
#   devmode_changed.bin       the same after it was asked for landscape and three copies
#   device_capabilities.bin   DeviceCapabilitiesW for each capability from 0, which is none, to
#                             DC_MEDIATYPES (35), in order, each laid out as a
#                             TSDEVICE_CAPABILITIES ([MS-RDPEXPS] 2.2.6)
#   print_ticket.xml          the print ticket of devmode.bin, validated, from
#                             PTConvertDevModeToPrintTicket and PTMergeAndValidatePrintTicket
#   print_capabilities.xml    PTGetPrintCapabilities with no ticket
# It also turns print_ticket.xml back with PTConvertPrintTicketToDevMode and says whether that is
# devmode.bin again.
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
[IO.File]::WriteAllBytes("$PSScriptRoot\devmode.bin", $devmode)

$DM_IN_BUFFER = 8
$DM_ORIENTATION = 0x1
$DM_COPIES = 0x100
$fields = $marshal::ReadInt32($buffer, 72)
$marshal::WriteInt32($buffer, 72, $fields -bor $DM_ORIENTATION -bor $DM_COPIES)
$marshal::WriteInt16($buffer, 76, 2)
$marshal::WriteInt16($buffer, 86, 3)
$output = $marshal::AllocHGlobal($size)
for ($i = 0; $i -lt $size; $i++) { $marshal::WriteByte($output, $i, 0) }
if ([Spooler]::DocumentPropertiesW($none, $printer, $name, $output, $buffer, $DM_IN_BUFFER -bor $DM_OUT_BUFFER) -ne 1) {
    throw 'DocumentPropertiesW failed for the changed devmode'
}
$changed = New-Object byte[] $size
$marshal::Copy($output, $changed, 0, $size)
$marshal::FreeHGlobal($output)
$marshal::FreeHGlobal($buffer)
[void][Spooler]::ClosePrinter($printer)
[IO.File]::WriteAllBytes("$PSScriptRoot\devmode_changed.bin", $changed)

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

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
public static class PrintTicket {
    const int JobScope = 2;
    const int PrinterDefaultDevmode = 1;
    [DllImport("prntvpt.dll", CharSet = CharSet.Unicode)]
    static extern int PTQuerySchemaVersionSupport(string printer, out uint version);
    [DllImport("prntvpt.dll", CharSet = CharSet.Unicode)]
    static extern int PTOpenProvider(string printer, uint version, out IntPtr provider);
    [DllImport("prntvpt.dll")]
    static extern int PTCloseProvider(IntPtr provider);
    [DllImport("prntvpt.dll")]
    static extern int PTReleaseMemory(IntPtr buffer);
    [DllImport("prntvpt.dll")]
    static extern int PTGetPrintCapabilities(IntPtr provider, IStream ticket, IStream capabilities, IntPtr error);
    [DllImport("prntvpt.dll")]
    static extern int PTConvertDevModeToPrintTicket(IntPtr provider, uint size, byte[] devmode, int scope, IStream ticket);
    [DllImport("prntvpt.dll")]
    static extern int PTMergeAndValidatePrintTicket(IntPtr provider, IStream ticket, IStream delta, int scope, IStream result, IntPtr error);
    [DllImport("prntvpt.dll")]
    static extern int PTConvertPrintTicketToDevMode(IntPtr provider, IStream ticket, int defaults, int scope, out uint size, out IntPtr devmode, IntPtr error);
    [DllImport("ole32.dll")]
    static extern int CreateStreamOnHGlobal(IntPtr memory, bool release, out IStream stream);

    static void Check(string call, int result) {
        Console.WriteLine("{0} 0x{1:X8}", call, result);
        Marshal.ThrowExceptionForHR(result);
    }
    static IStream Empty() {
        IStream stream;
        Marshal.ThrowExceptionForHR(CreateStreamOnHGlobal(IntPtr.Zero, true, out stream));
        return stream;
    }
    static IStream Rewound(IStream stream) {
        stream.Seek(0, 0, IntPtr.Zero);
        return stream;
    }
    static byte[] Bytes(IStream stream) {
        System.Runtime.InteropServices.ComTypes.STATSTG stat;
        stream.Stat(out stat, 1);
        var bytes = new byte[stat.cbSize];
        Rewound(stream).Read(bytes, bytes.Length, IntPtr.Zero);
        return bytes;
    }
    public static void Record(string printer, byte[] devmode, string folder) {
        uint version;
        Check("PTQuerySchemaVersionSupport", PTQuerySchemaVersionSupport(printer, out version));
        Console.WriteLine("version {0}", version);
        IntPtr provider;
        Check("PTOpenProvider", PTOpenProvider(printer, version, out provider));
        IStream capabilities = Empty(), converted = Empty(), ticket = Empty();
        Check("PTGetPrintCapabilities", PTGetPrintCapabilities(provider, null, capabilities, IntPtr.Zero));
        Check("PTConvertDevModeToPrintTicket", PTConvertDevModeToPrintTicket(provider, (uint)devmode.Length, devmode, JobScope, converted));
        Check("PTMergeAndValidatePrintTicket", PTMergeAndValidatePrintTicket(provider, Rewound(converted), null, JobScope, ticket, IntPtr.Zero));
        uint size;
        IntPtr buffer;
        Check("PTConvertPrintTicketToDevMode", PTConvertPrintTicketToDevMode(provider, Rewound(ticket), PrinterDefaultDevmode, JobScope, out size, out buffer, IntPtr.Zero));
        var back = new byte[size];
        Marshal.Copy(buffer, back, 0, back.Length);
        PTReleaseMemory(buffer);
        PTCloseProvider(provider);
        System.IO.File.WriteAllBytes(folder + "\\print_capabilities.xml", Bytes(capabilities));
        System.IO.File.WriteAllBytes(folder + "\\print_ticket.xml", Bytes(ticket));
        Console.WriteLine("the ticket's devmode is devmode.bin: {0}", Convert.ToBase64String(back) == Convert.ToBase64String(devmode));
    }
}
'@
[PrintTicket]::Record($name, $devmode, $PSScriptRoot)
