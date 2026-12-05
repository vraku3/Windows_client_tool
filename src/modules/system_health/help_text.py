"""Plain-language explanations for this pane; no Qt dependencies."""
INTRO = ('Findings explain servicing and reliability evidence; they do not repair the PC. Servicing buttons '
 'require administrator rights and can remove Windows component files after confirmation. Reset Base '
 'permanently removes uninstall options for currently installed updates and cannot be undone by this '
 'app.')

CONTROLS = {'Refresh Status': 'Read the boot, recovery, TRIM and volume state again. Changes nothing.',
 'Toggle Fast Startup': 'Turn Windows Fast Startup on or off (HiberbootEnabled). Asks first; takes effect at the next shutdown.',
 'Reboot into Recovery Environment (WinRE)...': 'Restart straight into Windows Recovery (shutdown /r /o). Asks first; save your work.',
 'Enable WinRE (reagentc /enable)': 'Turn the Windows Recovery Environment back on with reagentc /enable. Asks first; needs administrator rights.',
 'Enable SSD TRIM': 'Turn TRIM back on (fsutil behavior set DisableDeleteNotify 0). Asks first; needs administrator rights.',
 'Queue File System Check on Next Boot...': 'Schedule a chkdsk of the chosen volume at the next start. Asks first; the check can take a while at boot.',
 'Stop': 'Stop the latency sample before it finishes.',
 'Copy console': 'Copy the servicing console output to the clipboard.',
 'Refresh Findings': 'Read servicing, task, disk and event-log evidence again without repairing '
                     'anything. Some checks may be unavailable without administrator rights; allow time '
                     'for Windows queries.',
 'Copy finding': 'Copy the selected finding and its supporting evidence to the clipboard, replacing its '
                 'previous contents. No Windows changes.',
 'Open related tab': 'Navigate to the app pane related to this finding. Navigation alone does not apply '
                     "a repair; review the destination's actions before using them.",
 'Refresh Stats': 'Query timer resolution, platform clock and interrupt distribution.',
 'Run Latency Sample': 'Measure real-time kernel scheduling jitter and DPC execution delays over a 3-second sample.'}

HEADERS = {
    "Category": "Group the row belongs to.",
    "Power Setting": "Windows power-plan setting read from the active plan.",
    "AC Value": "Value used on mains power.",
    "DC Value": "Value used on battery.",
    "Process / Driver Keeping Awake": "Program or driver holding a power request (powercfg /requests).",
    "Reason": "Why it asked Windows to stay awake.",
    "Type": "Kind of wake source.",
    "Device / Wake Timer": "Device allowed to wake the PC, or a scheduled wake timer.",
    "Timestamp": "When it happened.",
    "Stop Code": "Bugcheck code of the crash (blue screen).",
    "Description": "What the stop code usually means.",
    "Parameters": "The four bugcheck parameters, for deeper analysis.",
    "Subsystem": "Part of Windows that wrote the dump or report.",
    "File": "File name.",
    "Size MB": "Size on disk in MB.",
    "Modified": "When the file was last written.",
    "Path": "Full location of the file.",
    "Application": "Program that crashed or stopped responding.",
    "Crashes": "Crashes recorded for it in the period.",
    "Hangs": "Times it stopped responding in the period.",
    "Latest": "Most recent crash or hang.",
    "Volume": "Drive or mount point.",
    "File System": "NTFS, ReFS, FAT32...",
    "Free Space / Total": "Free and total size of the volume.",
    "Dirty Bit Status": "Dirty means Windows will check the volume at the next start (fsutil dirty query).",
    "Autochk / Chkdsk Pending": "Whether a disk check is queued for the next start.",
    "Process": "Program name.",
    "PID": "Process id.",
    "Open Handles": "Handles the process holds open; a steadily growing count can mean a leak.",
    "Working Set (MB)": "Memory the process is using right now.",
    "Class": "Device class (display, network, storage, USB).",
    "Device": "Device name.",
    "MSI-Mode": "Whether the device uses Message Signaled Interrupts instead of line-based ones.",
    "Message Limit": "Maximum interrupt messages the driver asks for; blank means the default.",
    "Service": "Driver service name.",
    "Driver File": "Driver file (.sys) on disk.",
    "Version": "Driver file version.",
    "Date": "Driver date.",
    "Action": "Servicing action that ran.",
    "Exit Code": "Exit code it returned; 0 means success, 3010 means a restart is needed.",
    "Command": "Exact command line that ran.",
}

TABS = {'Findings': 'Read-only checks for pending servicing, orphaned tasks, upgrade headroom and other '
             'available evidence. Restricted checks may need administrator rights; Copy and navigation '
             'buttons do not repair anything.',
 'Servicing': 'Check the Windows component store or remove superseded components using DISM. '
              'Administrator rights and confirmations are required for cleanup; Reset Base additionally '
              'needs a clean scan, typed confirmation and a restore point, and has no undo.',
 'Latency & Timers': 'Inspect kernel timer resolution, hardware clock source, interrupt DPC distribution and real-time scheduling latency.',
 'Storage & Boot Health': 'Inspect Fast Startup, UEFI Secure Boot, Windows Recovery (WinRE), pending restart '
                          'markers, kernel memory pools, WinSxS packages, VSS writers, SSD TRIM, and volume '
                          'dirty-bit status. Most checks are read-only; queuing CHKDSK, resetting VSS services, '
                          'or rebooting into WinRE require confirmation and administrator rights.',
 'Crash & Stability': 'Inspect decoded BSOD / BugCheck history (Event 1001), Minidump and LiveKernelReports '
                      'dump files, and recent Application Error / Hang crash rankings. Supports cleaning old '
                      'dump files and launching Windows Memory Diagnostic.',
 'Power & Thermal': 'Inspect active Power Plan settings (CPU min/max, boost mode, PCIe ASPM, USB Selective '
                    'Suspend, Disk Idle), sleep blockers (powercfg /requests), last wake source, wake timers, '
                    'and wake-armed devices with one-click disarm and 5-second Energy Report generation.'}

