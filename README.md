<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>ForensiX</title>
  <style>
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      line-height: 1.6;
      max-width: 780px;
      margin: 40px auto;
      padding: 0 20px;
      color: #222;
    }
    h1 { border-bottom: 2px solid #eee; padding-bottom: 8px; }
    h2 { margin-top: 36px; border-bottom: 1px solid #eee; padding-bottom: 4px; }
    code {
      background: #f4f4f4;
      padding: 2px 6px;
      border-radius: 4px;
      font-family: Menlo, Consolas, monospace;
      font-size: 0.95em;
    }
    pre {
      background: #f4f4f4;
      padding: 14px;
      border-radius: 6px;
      overflow-x: auto;
    }
    pre code { background: none; padding: 0; }
    .note { background: #fff8e1; border-left: 4px solid #f0b400; padding: 10px 14px; border-radius: 4px; }
  </style>
</head>
<body>

<h1>ForensiX</h1>

<p>ForensiX is a digital forensics tool for the terminal. Give it a folder of evidence, and it reads the logs, files, network captures, and memory data, then tells you what needs a look. It runs entirely on your own computer and never sends anything out.</p>

<p>It's built for investigators and students who want clear answers without digging through raw files.</p>

<h2>Quick start</h2>

<p>Install it:</p>
<pre><code>python3 -m pip install .</code></pre>

<p>Check that it works:</p>
<pre><code>forensix --version</code></pre>

<p>Run it on the sample case:</p>
<pre><code>forensix examples/case-synthetic</code></pre>

<p>That's it. You get one summary in the terminal, and the full reports are saved in a new folder under <code>forensix-results/</code>.</p>

<h2>What you get</h2>

<p>When the run finishes, the summary shows:</p>

<ol>
  <li><strong>A verdict</strong>, such as "Found 6 things that need a look (2 high, 2 medium, 2 low)."</li>
  <li><strong>Findings</strong>, highest severity first, with the file and line where each one came from.</li>
  <li><strong>Incident sequences</strong>, the linked events told as a short story in time order.</li>
  <li><strong>Where the reports are saved</strong>, and an optional command to open them in your browser.</li>
</ol>

<p>Every result is an observation to review. ForensiX doesn't claim that a computer was compromised.</p>

<h2>Want more detail?</h2>

<p>Add <code>-v</code> to see the full results view:</p>
<pre><code>forensix examples/case-synthetic -v</code></pre>

<p>It shows everything the run found, in order: findings, incident sequences, host analysis, network results, memory results, the timeline, correlation links, evidence hashes and chain of custody, investigator notes, the stage log, and the report paths.</p>

<h2>Your own evidence</h2>

<p>Point ForensiX at a folder that holds your evidence:</p>
<pre><code>forensix path/to/your/evidence</code></pre>

<p>If the folder has a <code>case.json</code> file with the case settings, ForensiX uses it automatically. For full control over the settings, use:</p>
<pre><code>forensix case --config path/to/case.json</code></pre>

<p>Choose where the results go with <code>-o</code>:</p>
<pre><code>forensix path/to/evidence -o my-results</code></pre>

<h2>Viewing results in a browser (optional)</h2>

<p>The summary ends with a dashboard command. Run it to open the results in your browser:</p>
<pre><code>forensix dashboard forensix-results/&lt;folder&gt;/report_&lt;case&gt;.json</code></pre>

<p>Then open <a href="http://127.0.0.1:8080/">http://127.0.0.1:8080/</a> in your browser. The dashboard only runs on your computer, and it keeps running until you press Ctrl+C.</p>

<h2>What ForensiX looks at</h2>

<ul>
  <li><strong>Evidence integrity:</strong> SHA-256 and SHA-512 hashes, and a chain-of-custody record.</li>
  <li><strong>System logs and accounts:</strong> logins, failed logins, sudo use, and user and group files.</li>
  <li><strong>Persistence:</strong> cron jobs, services, and startup files.</li>
  <li><strong>Changes:</strong> new user accounts, password changes, and changes to SSH keys, from log lines.</li>
  <li><strong>Browser history:</strong> Firefox and Chromium profiles.</li>
  <li><strong>Network captures:</strong> TCP, DNS, HTTP, and TLS metadata from classic PCAP files.</li>
  <li><strong>Memory:</strong> processes with their command lines, kernel modules, and network sockets (through Volatility 3).</li>
  <li><strong>Timeline and links:</strong> one timeline across all sources, and links between related events.</li>
  <li><strong>Findings:</strong> rule-based, with plain explanations and a severity level for each.</li>
</ul>

<h2>What ForensiX does not do (yet)</h2>

<ul>
  <li>It doesn't scan files for malware, and it doesn't check file contents for packing or suspicious strings.</li>
  <li>It doesn't use YARA rules, threat-intelligence feeds, Zeek, tshark, or PDF export.</li>
  <li>It doesn't compare the evidence with an earlier copy of itself (no baseline option yet).</li>
  <li>It doesn't prove that a system was compromised. It shows observations for you to review.</li>
</ul>

<h2>Other commands</h2>

<p>Each of these runs on its own:</p>

<ul>
  <li><code>forensix note</code>: add or read notes about a case.</li>
  <li><code>forensix manifest</code>: create or check a list of evidence hashes.</li>
  <li><code>forensix custody</code>: show or change the chain-of-custody record.</li>
  <li><code>forensix timeline</code>: search the timeline by user, event type, or file.</li>
  <li><code>forensix dashboard</code>: open the results in your browser.</li>
  <li><code>forensix pcap</code>, <code>forensix memory</code>, <code>forensix triage</code>: look at one area on its own.</li>
  <li><code>forensix case</code>: the full analysis with more options.</li>
  <li><code>forensix run</code>: the V9 run with a case file.</li>
  <li><code>forensix pipeline</code>: the V9 pipeline with its own options.</li>
</ul>

<p>Run <code>forensix &lt;command&gt; --help</code> for the options of any command.</p>

<h2>Requirements</h2>

<ul>
  <li>Python 3.10 or newer.</li>
  <li>Linux or macOS. <em>(Confirm this before you publish.)</em></li>
  <li>Memory analysis needs Volatility 3, installed separately.</li>
</ul>

<h2>Development</h2>

<p>Run the test suite:</p>
<pre><code>PYTHONPATH=src pytest -q</code></pre>

<p>The suite has 1,925 tests, and they all pass.</p>

<h2>License</h2>

<p>Add your license here.</p>

<div class="note">
  <strong>Before you publish, check these by hand:</strong>
  <ul>
    <li>The Requirements section. Confirm the Python version and operating systems you've actually tested.</li>
    <li>The Volatility line. Confirm how you want memory analysis described.</li>
    <li>The test count. It changes each release, so update it when you publish.</li>
    <li>The license. Add your own.</li>
  </ul>
</div>

</body>
</html>
