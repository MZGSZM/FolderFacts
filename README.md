# FolderFacts

A single Python script that describes a folder's layout, sizes, dates and file types without copying any file contents into the report. It's for when you want an AI model, or another person, to understand what's in a folder without handing over the files themselves. It writes a Markdown report you can read, and a JSON version you can paste or upload somewhere.

## What you need

* Python 3.8 or newer. It only uses the standard library, so there's no pip install step.

I mostly use Windows, where you can install Python from python.org. On Linux it could be `sudo apt install python3`, `sudo dnf install python3`, or whichever package manager your system uses.

## Install

1. Download the script: `curl -LO https://github.com/MZGSZM/FolderFacts/releases/latest/download/folder_facts.py`
2. Make it executable: `chmod +x folder_facts.py`
3. Move it to a folder on your PATH: `mv folder_facts.py ~/.local/bin/`. It could be `~/bin` on your system, you'll have to check with `echo "$PATH"`.
4. Check that it runs: `folder_facts.py --version`

Now you can run it from any folder. On Windows, skip steps 2 and 3, and use `python folder_facts.py` from the folder you downloaded it to.

## Using it

1. Run it against a folder: `folder_facts.py /path/to/folder`. Without a path it scans the folder you're in.
2. Open `<folder>_report.md` in whichever editor or viewer you prefer.
3. Give `<folder>_report.json` to the AI model or program that needs it, or the Markdown one if it's a person.

Both files land in the folder you ran the command from. If that's also the folder you scanned they end up in there, and the next scan leaves them out. A 4,300-file, 1.2 GB folder takes around 8 seconds on my machine.

A report from an earlier run gets replaced. Any other file with the same name is left alone, and the script stops and tells you.

### Examples

Find out how much of a backup folder is truly duplicated:

```
folder_facts.py /mnt/backups --hash
```

A quick Markdown-only look at the top few levels of a big drive:

```
folder_facts.py /mnt/data --max-depth 3 --format md
```

See what changed since the last report:

```
folder_facts.py /mnt/data --compare data_report.json -o data_today
```

Hide the names, and keep a private map so you can translate the AI's answers back. DO NOT SHARE THE `.map.json` FILE THIS WRITES, since it turns every placeholder back into a real name:

```
folder_facts.py ~/Documents --anonymize --save-map
```

## What it reads, and what it writes

A name and a size can't tell you that a `.txt` file is really a PNG, or that a 128 KB "text" file is mostly zero padding, so the script has to look inside. This is all it reads:

* The first 64 KB and last 4 KB of every file, to work out what it is
* Text files up to 50 MB in full, to count lines
* JSON files up to 20 MB in full, to get their shape
* CSV files in full, whatever their size, to count rows
* The file list inside ZIP files, to count entries
* With `--hash`, whole files that have the same size, beginning and end

None of it is written to the report, and nothing is ever sent anywhere. Files that only exist in OneDrive or iCloud aren't opened at all, since that would download them. On Windows that goes for any file that takes up no space on disk, unless Windows compressed it.

Both versions of the report contain:

* Names, sizes, modification dates and extensions
* Space on disk, where it's different enough from the size to matter
* File kind, detected from the content: PNG, JPEG, ZIP, SQLite, Windows executable, private key, gzip and so on. Anything unrecognized is labelled zero-filled, high-entropy (compressed or encrypted) or plain binary.
* For text: encoding, line endings and line count
* Width and height of PNG, JPEG, GIF, WebP and BMP images. EXIF data is never parsed.
* ZIP entry count. Names inside the ZIP are not reported.
* JSON type and number of keys or items. Keys and values stay out.
* CSV row and column counts
* Executable bit and hard links

Some details are only in the JSON version: longest line, entropy, JSON nesting depth, uncompressed size of ZIP files and whether they have a password, and SQLite page size and count.

Three extras do copy content into the report. They're off unless you ask for them, and the report header says which ones were used:

* `--csv-headers` adds CSV column names. If the first row looks like data and not column names it's left out, since it could be someone's name and phone number. That check is careful but it's a guess, so look the report over before you share it.
* `--json-keys` adds top-level JSON key names. Some files use private things as keys, like email addresses, and those would show up.
* `--outline` adds the names of Python classes, functions and their arguments.

They show up under each file in the folder tree, in an "Opted-in extras" section, and in the JSON.

## What the report shows

* **Overview:** totals, space on disk, and how much is taken by repeated copies of the same file
* **Changes:** what was added, removed and changed, if you used `--compare`
* **Where the space is:** top-level folders and files, sorted by size
* **File kinds and file types:** by content and by extension, side by side
* **Size distribution and a month-by-month modification timeline**
* **Snapshot series:** folders whose subfolders are named by timestamp, like `20250520-213146`. For each one you get the snapshot count, number of backup runs, first and last date, gap between runs, and how the size changed.
* **Largest files:** grouped, so 24 copies of the same file show up once with a count
* **Repeated copies:** files with the same name and size, and how much space everything past the first copy uses
* **Recently modified:** the five newest files
* **Flags:** empty files and folders, files that aren't what their extension says (a WebP named `.jpg`, a PDF that's all zeros), names that look sensitive like `.env` or `id_rsa`, files that hold a private key, and verified duplicates if you used `--hash`
* **Skipped:** folders like `.git` and `node_modules` that are ignored by default, everything hidden, and how big it all is
* **Folder tree:** with sizes and file counts on every folder

### Folding

If a folder has three or more subfolders with identical layouts, like backup snapshots, the tree shows only the newest one, with a note that says which others there were and their size range. Dates inside filenames don't count as a difference, so `backup-20250101.zip` in one and `backup-20250102.zip` in the next still match. The JSON keeps the size, file count and date of every copy.

This is what keeps reports readable. On a backup folder with 12 to 24 snapshots per game, folding took the JSON down to about a fifth of the size. If you want every folder spelled out, use `--no-collapse`.

## Options

| Option | What it does |
|---|---|
| `-o NAME` | Name of the report, without `.md` or `.json`, or a folder to put it in. Default is `<folder>_report`. |
| `--format md\|json\|both` | Which files to write. Default is both. |
| `--compare OLD.json` | Add what changed since an older JSON report of the same folder. |
| `--max-depth N` | Don't list anything deeper than N levels. It still counts toward every size. |
| `--ignore NAME` | Skip a name or glob, like `'*.tmp'`. Repeat it for more. The report says how many it skipped, but not their names. |
| `--no-default-ignore` | Stop skipping `.git`, `node_modules`, `venv` and similar. |
| `--include-hidden` | Include dotfiles and dotfolders. |
| `--tree-limit N` | Max files listed per folder in the Markdown tree. Default 15. |
| `--dir-limit N` | Max subfolders listed per folder in the Markdown tree. Default 50. |
| `--no-collapse` | Show every folder instead of folding identical siblings. |
| `--collapse-min N` | How many identical siblings it takes to fold. Default 3. |
| `--hash` | Read whole files that look the same, to confirm real duplicates. |
| `--hash-limit MB` | With `--hash`, leave out files bigger than this. The report says how many. |
| `--no-sniff` | Skip kind, entropy and image checks. Text detection still runs. |
| `--pretty` | Indent the JSON so you can read it. It gets about twice as big. |
| `--anonymize` | Replace file and folder names with placeholders. |
| `--save-map` | With `--anonymize`, also write a private file that maps placeholders back to real names. |
| `--csv-headers` | Opt-in: include CSV column names. |
| `--json-keys` | Opt-in: include top-level JSON key names. |
| `--outline` | Opt-in: include Python class, function and argument names. |
| `-q` | No progress output. |
| `--version` | Print the version. |

It exits with 0 when the report was written, 1 when the folder can't be read or the report can't be written, 2 when an option is wrong, and 130 when you stop it with Ctrl+C.

## Anonymizing

`--anonymize` turns names into `dir_001`, `file_0042.dat` and so on. The report is named `folder_report_` plus the date and time, since the usual name would give the folder away.

* Common extensions are kept, since they're useful and rarely private. Any other one becomes `.ext01` and so on, because the "extension" of `Letter to J.Smith` is `.Smith`.
* A handful of well-known names like `README.md`, `package.json` and `Makefile` are kept.
* Names that are only a date or a number of up to four digits are kept, like `20250520-213146` or `01.dat`. Longer numbers are hidden, since they could be a phone or account number.
* The same real name always gets the same placeholder. That's what lets identical snapshot folders still fold, but it means someone can tell that two files share a name.

Sizes, dates and file kinds are not hidden. If those are sensitive for you, this isn't the right tool.

The opt-in extras aren't hidden either. The function names from `--outline` can be enough to recognize a file, so leave `--csv-headers`, `--json-keys` and `--outline` out if nobody should know what the files are.

The `.map.json` file is there so you can read the AI's answer and know which `file_0042.dat` it means. On Linux and macOS only your user can read it, and the script refuses to overwrite one.

## Comparing

`--compare` works by path, so run it on the same folder with the same options as the older report. If the options were different, the report says so. It can also read reports from before the script got its current name, when it was `folder-facts.py` and `folder-report.py`.

* A file counts as changed when its size or modification date is different. Reports only hold the date, so an edit on the same day that keeps the size is missed.
* Folded folders are compared as a whole, since a report doesn't list the files in them. Use `--no-collapse` for both reports if you want every file compared.
* Anonymized reports can't be compared, because placeholders change between runs.

## Limitations

* Repeated copies without `--hash` are grouped by name and size only. Two files can match on both and still differ inside. Use `--hash` to confirm.
* Hard links count toward a folder's size every time they show up, but only once toward space on disk, in the first folder they're found in.
* On Windows, space on disk isn't rounded up like Explorer's "Size on disk" is, so for most files it's the same as the size. The report leaves it out when it's the same for everything.
* Btrfs compression and reflinks don't show up in the space on disk.
* Symlinks and Windows junctions are listed but not followed.
* Folders more than 100 levels deep are counted but not listed.
* Snapshot detection only recognizes date-style names: `YYYYMMDD`, `YYYYMMDD-HHMMSS`, `YYYY-MM-DD` and close variants.
* The check for sensitive names is a pattern match, and it will miss things with ordinary names. Hidden files are checked by name only.
* If you scan `/` on Linux, add `--ignore proc --ignore sys`, since those hold files with made-up sizes. It skips every folder with those names, so you'll miss a few like `/usr/include/sys`.

## Making a release

1. Set `VERSION` in `folder_facts.py` to the version without a suffix. For both `v1.2.0` and `v1.2.0-rc1` that's `1.2.0`, since the workflow stamps the rest into the released copy.
2. Add an entry on top of `CHANGELOG.md` with the tag in its header, like `## 2027.10.01 - v1.2.0 - Short description`.
3. Push both to main: `git push origin main`
4. On GitHub, go to Releases and draft a new release.
5. Create the tag there, like `v1.2.0`.
6. Leave the title and notes empty, since the workflow writes both.
7. If the tag has a suffix like `-rc1`, tick "Set as a pre-release".
8. Publish it.
9. Go to Actions, click Release, then Run workflow.
10. Pick the tag under "Use workflow from", or leave that on main and type the tag in the box.
11. Run it.

Now the release has `folder_facts.py`, a zip with the script and its docs, and the title and notes from `CHANGELOG.md`. If something doesn't match, the workflow stops before it touches the release, and the error says what to fix. Running it again on the same tag replaces the files and the notes.

Every candidate gets its own tag and its own entry, `v1.2.0-rc1` and then `v1.2.0-rc2`, and the final `v1.2.0` gets a new entry on top of them. A change you make after a candidate went out goes in a new entry too, since the workflow builds from the tag.

## More

* [CHANGELOG.md](CHANGELOG.md): what changed in each update
* [maintenance.md](maintenance.md): what to check every couple of months

## License

MIT. The full text is in [LICENSE](LICENSE).
