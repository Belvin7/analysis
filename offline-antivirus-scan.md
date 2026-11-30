# Malware scan command sheet (VS Code terminal)

Times are rough guesses, not measurements. The `time` output of the 152 MB run is your real baseline.

## Folder map

| Folder | Source | Size |
|---|---|---|
| `~/analysis/mixedfiles/virus0` | 120SampleSnapshot.zip | 152 MB |
| `~/analysis/mixedfiles/virus1` | VirusShare_00493.zip | 17 GB |
| `~/analysis/mixedfiles/virus2` | VirusShare_00495_a.zip | 17 GB |
| `~/analysis/mixedfiles/virus3` | VirusShare_00496.zip | 17 GB |
| `~/mixedfiles-scantest` | existing clean test folder | 16 MB |

Scan only the extracted folders, never the zips.

## 0. Extract the zips - Skip, since i will be extracting manually from file manager

```bash
mkdir -p ~/analysis/mixedfiles/virus0 && unzip -P infected -q ~/analysis/mixedfiles/120SampleSnapshot.zip -d ~/analysis/mixedfiles/virus0
mkdir -p ~/analysis/mixedfiles/virus1 && unzip -P infected -q ~/analysis/mixedfiles/VirusShare_00493.zip -d ~/analysis/mixedfiles/virus1
mkdir -p ~/analysis/mixedfiles/virus2 && unzip -P infected -q ~/analysis/mixedfiles/VirusShare_00495_a.zip -d ~/analysis/mixedfiles/virus2
mkdir -p ~/analysis/mixedfiles/virus3 && unzip -P infected -q ~/analysis/mixedfiles/VirusShare_00496.zip -d ~/analysis/mixedfiles/virus3
```

If unzip fails, use `7z x -pinfected -o<folder> <zip>` instead.

## A. Pre-checks (once)

```bash
bash -n ~/scan3.sh && echo "syntax OK"    # no syntax errors
grep -nE "unzip|7z|ZIPPASS" ~/scan3.sh    # should print nothing
df -h ~                                   # free disk space
nproc                                     # CPU cores (YARA uses all)
ls ~/tools/yara-forge/packages/extended/  # should list yara-rules-extended.yar
```

## B. Start a session that survives closing VS Code

```bash
setsid tmux new -s scan
```

- Detach: `Ctrl+b`, release, then `d`
- Reattach: `tmux attach -t scan`
- Already inside tmux? Skip this step.

## C. Full scan, one folder at a time (inside tmux)

Run them one after another, never in parallel.

**1. Clean test folder (~1 to 2 min)**
```bash
time bash ~/scan3.sh ~/mixedfiles-scantest 2>&1 | tee ~/scan_test.out
```

**2. virus0, 152 MB (~5 to 15 min)**
```bash
{ time RUN_SC0PE=0 bash ~/scan3.sh ~/analysis/mixedfiles/virus0 ; } 2>&1 | tee ~/scan_virus0.out
```
Check this before the big runs. It should show real ClamAV and YARA hits.

**3. virus1, 17 GB (~2 to 5 h; +1 to 3 h with Qu1cksc0pe)**
```bash
{ time RUN_SC0PE=0 bash ~/scan3.sh ~/analysis/mixedfiles/virus1 ; } 2>&1 | tee ~/scan_virus1.out
```

**4. virus2, 17 GB (same)**
```bash
{ time RUN_SC0PE=0 bash ~/scan3.sh ~/analysis/mixedfiles/virus2 ; } 2>&1 | tee ~/scan_virus2.out
```

**5. virus3, 17 GB (same)**
```bash
{ time RUN_SC0PE=0 bash ~/scan3.sh ~/analysis/mixedfiles/virus1 ; } 2>&1 | tee ~/scan_virus1.out
```

Total for the three big runs: roughly 6 to 15 h, or 10 to 25 h with Qu1cksc0pe.
Remove `RUN_SC0PE=0` to include Qu1cksc0pe.

## D. Check results after each run

```bash
L=~/scan_logs/$(ls -t ~/scan_logs | head -1); echo $L; ls $L
grep -c ' FOUND$' $L/clamav_summary.txt                       # ClamAV detections
wc -l $L/yara_extended.log $L/hashscan_matches.txt $L/file_md5.txt $L/file_sha256.txt
cat $L/yara_extended.err $L/hashscan.err                      # should be empty
grep -iE "warning|error" $L/clamav_summary.txt | head         # skipped files over 2 GiB
```

## E. Individual tools (run one scanner on its own)

Set these first:
```bash
T=~/analysis/mixedfiles/virus1
OUT=~/scan_logs/manual_$(basename $T)_$(date +%Y%m%d_%H%M%S); mkdir -p $OUT
```

**ClamAV (~20 to 60 min per 17 GB)**
```bash
time clamscan -r --max-filesize=4000M --max-scansize=4000M --log=$OUT/clamav.log $T > $OUT/clamav_summary.txt 2>&1
```

**YARA Forge extended (~1 to 4 h per 17 GB)**
```bash
time yara -r -w -p $(nproc) ~/tools/yara-forge/packages/extended/yara-rules-extended.yar $T > $OUT/yara_extended.log 2> $OUT/yara_extended.err
```

**MD5 + SHA256 lists (~20 to 40 min per 17 GB for both)**
```bash
time find $T -type f -exec md5sum {} + > $OUT/file_md5.txt
time find $T -type f -exec sha256sum {} + > $OUT/file_sha256.txt
```

**HashDB offline lookup (seconds to a few minutes; needs file_md5.txt)**
```bash
awk '{print tolower($1)}' $OUT/file_md5.txt | sort -u > $OUT/hashes.txt
sqlite3 -readonly ~/sc0pe_Base/HashDB > $OUT/hashscan_matches.txt <<SQL
CREATE TEMP TABLE f(hash TEXT);
.import $OUT/hashes.txt f
CREATE INDEX idx_f ON f(hash);
SELECT h.hash, h.name FROM HashDB h JOIN f ON lower(h.hash)=f.hash;
SQL
```

**Qu1cksc0pe hashscan (~1 to 3+ h per 17 GB; run live to see the full screen)**
```bash
cd ~/tools/Qu1cksc0pe && source sc0pe_venv/bin/activate
python qu1cksc0pe.py --folder $T --hashscan
deactivate; cd ~
```

## F. Cleanup and safety

```bash
tmux kill-session -t scan                 # end the session when all scans are done
rm -rf ~/analysis/mixedfiles/virus1       # delete extracted samples when finished
```

- Never open or run the samples. Keep the VM network off and take a snapshot first.
- Don't move or delete files in a folder while it is being scanned.
- ClamAV can't fully scan files over 2 GiB; check the warnings line in section D.
- VirusShare packs have tens of thousands of small files, which slows every step. Scale your estimates from the virus0 `time` output.
