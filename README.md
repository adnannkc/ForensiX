# ForensiX

ForensiX is a digital forensics tool for the terminal. Give it a folder of evidence, and it reads the logs, files, network captures, and memory data, then tells you what needs a look. It runs entirely on your own computer and never sends anything out.

It's built for investigators and students who want clear answers without digging through raw files.

## Quick start

Install it:

```bash
python3 -m pip install .
```

Check that it works:

```bash
forensix --version
```

Run it on the sample case:

```bash
forensix examples/case-synthetic
```

That's it. You get one summary in the terminal, and the full reports are saved in a new folder under `forensix-results/`.

## What you get

When the run finishes, the summary shows:

1. **A verdict**, such as "Found 6 things that need a look (2 high, 2 medium, 2 low)."
2. **Findings**, highest severity first, with the file and line where each one came from.
3. **Incident sequences**, the linked events told as a short story in time order.
4. **Where the reports are saved**, and an optional command to open them in your browser.

Every result is an observation to review. ForensiX doesn't claim that a computer was compromised.

## Want more detail?

Add `-v` to see the full results view:

```bash
forensix <folder> -v
```

Replace `<folder>` with your evidence folder. For the sample case, use `examples/case-synthetic`.

It shows everything the run found, in order: findings, incident sequences, host analysis, network results, memory results, the timeline, correlation links, evidence hashes and chain of custody, investigator notes, the stage log, and the report paths.

## Your own evidence

Point ForensiX at a folder that holds your evidence:

```bash
forensix path/to/your/evidence
```

If the folder has a `case.json` file with the case settings, ForensiX uses it automatically. For full control over the settings, use:

```bash
forensix case --config path/to/case.json
```

Choose where the results go with `-o`:

```bash
forensix path/to/evidence -o my-results
```

## Viewing results in a browser (optional)

The summary ends with a dashboard command. Run it to open the results in your browser:

```bash
forensix dashboard forensix-results/<folder>/report_<case>.json
```

Then open http://127.0.0.1:8080/ in your browser. The dashboard only runs on your computer, and it keeps running until you press Ctrl+C.

## What ForensiX looks at

- **Evidence integrity:** SHA-256 and SHA-512 hashes, and a chain-of-custody record.
- **System logs and accounts:** logins, failed logins, sudo use, and user and group files.
- **Persistence:** cron jobs, services, and startup files.
- **Changes:** new user accounts, password changes, and changes to SSH keys, from log lines.
- **Browser history:** Firefox and Chromium profiles.
- **Network captures:** TCP, DNS, HTTP, and TLS metadata from classic PCAP files.
- **Memory:** processes with their command lines, kernel modules, and network sockets (through Volatility 3).
- **Timeline and links:** one timeline across all sources, and links between related events.
- **Findings:** rule-based, with plain explanations and a severity level for each.

## Other commands

Each of these runs on its own:

- `forensix note`: add or read notes about a case.
- `forensix manifest`: create or check a list of evidence hashes.
- `forensix custody`: show or change the chain-of-custody record.
- `forensix timeline`: search the timeline by user, event type, or file.
- `forensix dashboard`: open the results in your browser.
- `forensix pcap`, `forensix memory`, `forensix triage`: look at one area on its own.
- `forensix case`: the full analysis with more options.
- `forensix run`: the V9 run with a case file.
- `forensix pipeline`: the V9 pipeline with its own options.

Run `forensix <command> --help` for the options of any command.

## Requirements

- Kali Linux. *(Confirm this is the system you've tested on.)*
- Python 3.10 or newer. *(Confirm before you publish.)*
- Memory analysis needs Volatility 3, installed separately.

## Development

Run the test suite:

```bash
PYTHONPATH=src pytest -q
```

The suite has 1,925 tests.
