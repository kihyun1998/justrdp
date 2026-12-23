# Easy Print answers of an in-box driver

What the "Microsoft Print to PDF" driver of Windows 11 (10.0.26300) answers through the Windows
API, for the real-VM Easy Print tests (#784, #785, #786). Recorded on 2026-12-23 by `record.ps1`, which needs
no administrator and prints nothing:

    powershell -NoProfile -ExecutionPolicy Bypass -File record.ps1

| File | What it holds |
|---|---|
| `devmode.bin` | The driver's default `DEVMODEW` with its private bytes, from `DocumentPropertiesW`: 5,428 bytes |
| `devmode_changed.bin` | `devmode.bin` after the driver was asked for landscape and three copies, from `DocumentPropertiesW` with `DM_IN_BUFFER`: 5,428 bytes |
| `device_capabilities.bin` | `DeviceCapabilitiesW` for each value from 0 to `DC_MEDIATYPES` (35), 36 entries, each as a `TSDEVICE_CAPABILITIES` (`[MS-RDPEXPS]` 2.2.6): 12,160 bytes. Value 0 is no capability and holds the driver's failure |
| `print_ticket.xml` | The print ticket of `devmode.bin`, from `PTConvertDevModeToPrintTicket` and `PTMergeAndValidatePrintTicket` of `prntvpt.dll`: 9,144 bytes. Turned back with `PTConvertPrintTicketToDevMode` it is `devmode.bin` again |
| `print_capabilities.xml` | The printer's capabilities, from `PTGetPrintCapabilities` with no ticket: 49,163 bytes. Its two display names follow the language of the process that asks |

Every string in the files was read before they were committed, those of the devmode both XML files
carry in base64 included: the printer's name, "Microsoft Print to PDF", the driver's own keywords and
the English paper and display names. No user, machine or path is in them. A new recording is read the same way.
