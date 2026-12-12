# Secret Sweep

**Check a project before you make it public.**

AI tools make it easy to build something in an afternoon and push it to GitHub that night. They also make it easy to publish your API key, your `.env` file, a photo with your home's GPS location, or your real name and email on every commit. Bots scan GitHub for keys around the clock, and a leaked key can be used within minutes.

Secret Sweep checks the files that *would* be published, and optionally your whole git history, before anyone else sees them.

```bash
python secret_sweep.py path/to/your/project
```

One file, no installs, Python 3.8+. It only reads files.

## Example

```
SECRET SWEEP  // Carr.Sec
~/projects/my-app  ·  42 files that would be published  ·  history checked

 DON'T PUBLISH YET   4 high, 2 medium, 1 low

 HIGH  OpenAI API key in the code  config.py:1
   sk-p…CD (48 chars)
   Fix: Delete it, then make a new key with whoever issued it. Load it from an environment variable instead.

 HIGH  Photo has a GPS location in it  img/desk.jpg
   Taken at 30.26783, -97.74167. Anyone who downloads it can see where.

 HIGH  GitHub token in an old commit  old.py @ commit a83db64:1
   ghp_…89 (40 chars)
   Fix: Change this key now: it's public as soon as the history is.

 HIGH  "Jordan Realname" is in your commit history  git history

[MEDIUM] Your next commits will publish your email  git config
   jordan.realname@gmail.com is saved on every commit, and anyone can read it on GitHub.

[MEDIUM] Your computer's username is in your files  config.py:3
   Folder paths like C:\Users\jordanr\ show up (jordanr).
```

## What it finds

- **Keys and passwords:** OpenAI, Anthropic, GitHub, AWS, Google, Stripe, Slack, Discord, Telegram, npm, Hugging Face, Notion, SendGrid, database links with passwords, private key blocks, and things like `api_key = "…"` that look real (placeholders and `os.environ[...]` are skipped).
- **Files that shouldn't be public:** `.env` files (not `.env.example`), SSH keys, `.pem`/`.p12`/keystores, cloud service account keys, `.npmrc` with tokens, `.netrc`, Terraform state, shell history, browser `.har` recordings, databases, `.DS_Store`.
- **You:** your git email (if it isn't GitHub's no-reply address), names and emails across your commit history, your computer's username in file paths (`C:\Users\yourname\`), and any word you ask it to look for with `--name`.
- **Photos:** JPEGs with GPS coordinates in them.
- **History** (`--history`): secrets and sensitive files in old commits. Deleting a file doesn't remove it from git history, and the history is published too.

## Options

```
python secret_sweep.py [folder]
  --history          also check every old commit (slower)
  --name "Jane Doe"  a word that must never be published (repeat for more)
  --json             machine-readable output
  --quiet            hide LOW items
  --install-hook     check automatically before every commit
```

In a git repo, it checks what git would publish: tracked files plus new files that aren't in `.gitignore`. Exit code is 1 when anything HIGH is found.

## Check every commit automatically

```bash
python secret_sweep.py --install-hook
```

From then on, a commit that adds a key is stopped before it's made. Skip the check once with `git commit --no-verify`. To always look for your real name, set `SECRET_SWEEP_NAMES="Jane Doe,janedoe"` in your environment. The name stays on your computer and never goes into the project.

## Fake keys in tests

Add `# secret-sweep: ignore` (or `// secret-sweep: ignore`) to the line. To skip whole files, list them in a `.secretsweepignore` file using the same patterns as `.gitignore`.

## Already published a key?

1. **Make a new key right away** with whoever issued it, and delete the old one. This is the step that actually matters.
2. Then remove it from the code, and from history if you can (`git filter-repo`), or start a fresh repository.

## License

MIT. Made by [Carr.Sec](https://carrsec.pages.dev).
