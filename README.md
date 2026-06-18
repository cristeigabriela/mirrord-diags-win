# mirrord-diags-win

A self-contained Windows diagnostics collector for [mirrord](https://mirrord.dev).

It gathers a broad machine snapshot — OS & hardware, **all running processes** (with command lines),
**installed software**, **drivers** (kernel, minifilters, signed PnP), **services**, **security
software** (AV/EDR), .NET runtimes, network, and any mirrord layer logs / crash artifacts on the box
— and writes a single styled **HTML report**. A *Summary & findings* section at the top combines
everything into a best-guess conclusion, flagging the usual reasons the mirrord layer fails to load
or initialize on a client machine (most often endpoint security blocking DLL injection / API
hooking).

Nothing is uploaded anywhere — the script only reads local state and writes one `.html` file.
Review it before sharing.

## Run it — one line, no download

Open **PowerShell** (ideally *Run as administrator* for the most complete report) and run:

```powershell
irm https://raw.githubusercontent.com/cristeigabriela/mirrord-diags-win/main/mirrord-diagnostics.ps1 | iex
```

This downloads and runs the script **in memory** (no execution-policy change needed), then opens the
HTML report when it finishes. Send that one `.html` file to your MetalBear contact.

### Also check the app you run under mirrord

To additionally verify whether the mirrord layer actually loaded into your process (e.g. `node`):

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/cristeigabriela/mirrord-diags-win/main/mirrord-diagnostics.ps1))) -TargetProcess node
```

## Run it — downloaded

```powershell
powershell -ExecutionPolicy Bypass -File .\mirrord-diagnostics.ps1 [-TargetProcess <name|pid>] [-OutputPath <folder>]
```

| Parameter        | Default        | Description                                                       |
| ---------------- | -------------- | ----------------------------------------------------------------- |
| `-OutputPath`    | Desktop        | Folder (or full `.html` path) for the report.                     |
| `-TargetProcess` | _(none)_       | App run under mirrord; checks whether the layer DLL is loaded.    |
| `-NoOpen`        | _(off)_        | Don't open the report in a browser when finished.                 |

## What it collects

- **System & hardware** — OS build, edition, virtualization, CPU/RAM/BIOS
- **Running processes** — name, PID/PPID, session, path, command line
- **Installed software** — from the registry uninstall keys (not the slow/destructive `Win32_Product`)
- **Drivers** — kernel drivers, minifilter drivers (`fltmc`), signed PnP drivers
- **Services** — all services with state, start mode, account, path
- **Security software** — Windows Security Center, live Defender status, and a curated AV/EDR
  process/service/driver signature match
- **.NET runtimes** and **network** configuration
- **mirrord context** — version, `MIRRORD_*` environment, logs & crash artifacts, layer-loaded check
- **Recent error events** — Application & System logs (errors/critical, last 7 days)

> **Privacy:** the report describes your machine (software, processes, command lines, network) and
> may contain sensitive values. It is never uploaded by the script. Share it only with your
> MetalBear / mirrord support contact.
