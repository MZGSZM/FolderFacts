# Changelog

Format: [Better Changelogs](https://github.com/NullAngst/Better_Changelogs)

## 2026.12.29 - v1.0.0-rc3 - Compressed files full of zeros - Release [here](https://github.com/MZGSZM/FolderFacts/releases/tag/v1.0.0-rc3)

* Fixed files full of zeros not being opened when Windows compression is turned on for them. They show up as "zero-filled" again, and a damaged PDF or photo like that is back in the list of files that don't match their extension.

Why: Windows says those files take up no space on disk, so the new check in v1.0.0-rc2 took them for online-only files.

## 2026.12.29 - v1.0.0-rc2 - Script renamed, real disk sizes on Windows, better file kinds, more care with online-only files - Release [here](https://github.com/MZGSZM/FolderFacts/releases/tag/v1.0.0-rc2)

* BREAKING: The script is now `folder_facts.py`, with an underscore. Update any command or scheduled job that runs `folder-facts.py`. Your old reports still work with `--compare`.
* Added width and height for WebP images.
* Added icons as a file kind, so `favicon.ico` doesn't show up as plain binary.
* Added a second check that keeps online-only files closed on Windows. The script never opens a file that takes up no space on disk, no matter how a sync program marks it.
* Added a note to the report and the README that `--anonymize` doesn't hide what `--csv-headers`, `--json-keys` and `--outline` add.
* Changed space on disk to the real number on Windows, where it used to repeat the file size. The report leaves it out when it's the same for every file.
* Fixed small compressed or encrypted files showing up as plain binary.
* Fixed some binary files being taken for UTF-16 text.

Why: The first test runs on Windows turned most of these up. The new name follows how Python files are usually named, and it's easier to change before the first full release.

## 2026.12.28 - README corrections

* Fixed the README saying the author runs openSUSE and has `~/bin` on their PATH.
* Changed the install step to use `~/.local/bin`.

Why: Both lines about the author's setup went in without being checked.

## 2026.12.28 - v1.0.0-rc1 - New name, own repo, privacy leaks closed, correct sizes, comparing reports - Release [here](https://github.com/MZGSZM/FolderFacts/releases/tag/v1.0.0-rc1)

* BREAKING: This is now called FolderFacts, and the script is `folder-facts.py`. It was `folder-report.py` in `MZGSZM/scripts`. Update any command or scheduled job that runs the old one. Your old reports still work with `--compare`.
* BREAKING: The JSON report has a new layout, schema version 3. `possibly_sensitive_filenames` is now `possibly_sensitive_files` with a reason for each, `median_gap_days` is now `median_gap_seconds`, and sizes on disk were added. Update anything that reads the old layout.
* BREAKING: Anonymized reports are now named `folder_report_` plus the date and time. Use `-o` if something expects a fixed name.
* BREAKING: The script stops when `-o` points at a file that isn't one of its own reports, or when a `.map.json` with that name exists. Both used to be overwritten. Pick another name, or delete the old file first.
* SECURITY: Fixed `--anonymize` showing part of a name that has a dot in it, like `Dr. Smith medical records`. Extensions it doesn't know become `.ext01`.
* SECURITY: Fixed `--anonymize` showing names made of digits, like phone and account numbers. Only dates and numbers of up to four digits are kept.
* SECURITY: Fixed `--csv-headers` putting the first row in the report when it's data and not column names.
* SECURITY: Fixed the `.map.json` file being readable by every user on the computer.
* SECURITY: Fixed file names, CSV column names and JSON keys being able to break out of the report's formatting, which could pass text off as instructions to an AI model.
* DEPRECATED: `--compact` still works but does nothing, since compact JSON is the default now. Use `--pretty` for the indented kind.
* Added `--compare` to show what was added, removed and changed since an older report.
* Added space on disk next to file sizes.
* Added flags for files that aren't what their extension says, like a WebP named `.jpg` or a PDF that's all zeros or random bytes. The flag now lists the files too.
* Added a flag for files that hold a private key.
* Added the names and sizes of folders that are ignored by default, and the size of everything hidden, to the "Skipped" section.
* Added `--hash-limit`, `--pretty` and `--version`.
* Added clear exit codes, listed in the README.
* Changed `--hash` to include files over 200 MB, which it used to skip without saying so. It also reads a lot less, since it only hashes files that share a size, a beginning and an end.
* Changed folding to show the newest folder and not the last one by name, to spell out the names when they have nothing in common, and to ignore dates inside filenames.
* Changed sorting so `run_2` comes before `run_10`.
* Changed `--outline` to read code written for any Python version, and to include every kind of argument.
* Fixed hard links being counted as copies that waste space.
* Fixed `--max-depth` leaving everything below the limit out of the sizes.
* Fixed crashes on file names that aren't valid UTF-8, impossible modification dates, deeply nested folders, JSON and Python, and some CSV files.
* Fixed an unwritable output folder only showing up after the whole scan. A failed write no longer damages the previous report.
* Fixed `.env`, `.ssh/id_rsa` and other hidden files never being flagged as sensitive.
* Fixed false mismatch flags on `.xlsm`, `.docm`, `.pyd`, `.gpkg`, `.ts` video and short text files with accents or emoji.
* Fixed folders being called empty when they only hold hidden, ignored or linked items.
* Fixed hourly snapshots being counted as one backup run, and the median gap being wrong for an even number of gaps.
* Fixed line counts, CSV and JSON for UTF-16 files, and CRLF files being called "mixed".
* Fixed one-column CSV files being split on a letter.
* Fixed earlier reports being included when you scan the folder they're in.
* Fixed `--no-sniff` turning off `--json-keys` and `--outline`, `--ignore build/` matching nothing, and `-o report.md` writing `report.md.md`.
* Fixed Windows junctions being followed, and OneDrive and iCloud files being downloaded by a scan.
* Fixed every file being marked `exec` on drives that are mounted without permissions.

Why: A review turned up names leaking through `--anonymize` and sizes that were wrong for hard-linked backups. The script had also outgrown `MZGSZM/scripts`, and its old name was too close to other tools.
