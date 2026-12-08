# File & Payload Discovery Workflow (`/discover.md`)

Scan a target file or forensic directory for embedded, archived, or contained artifacts so the analyst can choose which file(s) to triage next. Do NOT execute any sample and do NOT run `pyghidra-mcp` or full decompilation loops here.

## Steps

1. **Check Target & Mode:** Confirm the path exists (if missing, stop and ask). Determine whether the target is a **Single File** or a **Directory**, and create a staging folder `STAGE="/tmp/discover_$(date +%s)"`.

2. **Collect Artifacts Safely (Pick One Mode):**
   * **Mode A — Forensic Directory (Low-Token Single Pass):**
     * Exclude boilerplate cache noise (`node_modules`, `npm-cache`, `node-compile-cache`, `.git`, `__pycache__`).
     * Run a **single** inventory command capturing exact verbatim path, byte size, and MIME type into `"$STAGE/inventory.tsv"`:
       ```bash
       find "<target_dir>" -type d \(-name 'node_modules' -o -name 'npm-cache' -o -name 'node-compile-cache' -o -name '.git'\) -prune -o \
         -type f \( \ -iname '*.exe' -o -iname '*.dll' -o -iname '*.bpl' -o -iname '*.msi' -o -iname '*.sys' \ -o -iname '*.bat' -o -iname '*.cmd' -o -iname '*.ps1' -o -iname '*.js' -o -iname '*.vbs' -o -iname '*.lnk' \ -o -iname '*.pdf' -o -iname '*.txt' -o -iname '*.reg' \ -o -iname '*.ini' -o -iname '*.cfg' -o -iname '*.conf' -o -iname '*.json' -o -iname '*.db' -o -iname '*.dat' \ -o -iname '*.zip' -o -iname '*.7z' -o -iname '*.rar' -o -iname '*.tar' -o -iname '*.gz' -o -iname '*.iso' -o -iname '*.cab' \ \) -print0 | while IFS= read -r -d '' f; do
           printf '%s\t%s\t%s\n' "$f" "$(stat -c\%s "$f")" "$(file -b --mime-type "$f")"
         done > "$STAGE/inventory.tsv"
       ```
     * Read `"$STAGE/inventory.tsv"` once. Do **not** run `monodis`, overlay dumps, or raw file reads on binaries during directory discovery (leave deep inspection for `/triage.md`). Only extract if archives (`.zip`, `.7z`, `.rar`, `.tar`, `.gz`, `.iso`, `.cab`) appear, unpacking up to 2 levels into `"$STAGE"` followed by `chmod -R a-x "$STAGE"`.
   * **Mode B — Single File / Container:**
     * Unpack archives/containers (`.zip`, `.7z`, `.rar`, `.tar`, `.gz`, `.iso`, installers/CABs) up to 2 levels safely into `"$STAGE"` and strip execute bits (`chmod -R a-x "$STAGE"`).
     * For single **PE / .NET** targets (under 15 MB), check file magic/type and inspect embedded resources, sections/overlays, or `.NET` resources/references using `monodis` / static inspection tools (never `pyghidra-mcp`). Write any extracted embedded resource or blob to a file inside `"$STAGE"` with `chmod -R a-x "$STAGE"` so it has a real disk path for `/triage.md`.

3. **Anomaly-First Prioritization:**
   * **High:**
     * Extension vs. MIME/magic mismatches (e.g., `.pdf` or `.txt` detected as `application/javascript` or executable).
     * Small user-space binaries (**< 500 KB** `.exe`, `.dll`, `.bpl`) in `AppData` or `Temp`.
     * Registry/persistence exports (`*registry*`, `*run*`, `.reg`).
     * Small staging/config/state files (**< 5 KB** `.ini`, `.db`, `.dat`, `.txt`, `.bat`) co-located in the exact same folder as a suspicious `.exe`/`.dll`/`.bpl`.
   * **Medium:** Custom scripts (`.bat`, `.ps1`, `.js`, `.vbs`) in `AppData`/`Temp` (excluding standard Node/npm helper scripts like `npx.ps1` or `install_tools.bat` inside `node-v*`).
   * **Hash-Only (Exclude from `/triage.md` Top Picks):** Massive runtimes (**> 15 MB**, e.g., `node.exe`) and large co-located utilities (**> 1 MB**, e.g., `TRegSvr.exe`). Flag for `sha256sum` / VirusTotal lookup instead.
   * **Low:** Boilerplate runtime docs, licenses, and unrelated text files.

4. **Output & Save Report:**
   * Save strictly to `./reports/discovery_report.md` at the workspace root (create `./reports/` if needed; **never** write inside forensic evidence directories).
   * Preserve every path **verbatim** from `"$STAGE/inventory.tsv"`—never shorten or collapse nested directory names.
   * Output a compact 5-column table (`Path / Resource` | `Type` | `Size` | `Priority` | `Reason`) with no long prose descriptions.
   * End with **Recommended Next Triage Targets**: list the top **3–5 highest-signal** `/triage.md <exact_verbatim_path>` commands ordered by anomaly severity (magic-byte mismatches and small sideloaded DLLs/BPLs first; exclude `Hash-Only` binaries).