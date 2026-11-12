# Connecting Kyberlift to GitHub

Kyberlift can open a pull request for a migration whose verification PASSED. It authenticates
as a GitHub App that you create and control. It never merges, never pushes to an existing branch,
and never changes repository or branch-protection settings.

## 1. Create a test repository

Use a throwaway private repository you own. Because verification only runs Kyberlift's own
fixtures, the repository must contain exactly one fixture and nothing else. With the GitHub CLI
(`brew install gh`, then `gh auth login --web`):

```bash
cp -R ~/Downloads/kyberlift/examples/go/classical-tls ~/kyberlift-pq-demo
cd ~/kyberlift-pq-demo
git init -b main
git config user.name "$(gh api user -q .login)"
git config user.email "$(gh api user -q .id)+$(gh api user -q .login)@users.noreply.github.com"
git add . && git commit -m "Classical TLS example"
gh repo create kyberlift-pq-demo --private --source . --push
```

Do not add other files to this folder (on macOS, avoid opening it in Finder, which can create
`.DS_Store`). The `.git` folder is ignored when Kyberlift checks that the code is a known fixture.

## 2. Create the GitHub App

Open https://github.com/settings/apps/new. **Set the permissions now**: an app created without
repository permissions can be installed, but cannot be given any repository.

| Field | Value |
|---|---|
| GitHub App name | anything unique, e.g. `kyberlift-` followed by your username |
| Homepage URL | any public URL, e.g. your test repository |
| Webhook | untick **Active** (a local API on 127.0.0.1 cannot receive webhooks; see step 5) |
| Repository permissions | **Contents: Read and write**, **Pull requests: Read and write**. Metadata becomes Read-only automatically. Leave everything else at No access. |
| Where can this app be installed | Only on this account |

After creating it, on the app's settings page:

1. Copy the **Client ID** (starts with `Iv`). It is an identifier, not a secret.
2. Open **Credentials**, then the **Key pairs** tab, and generate a private key. A file ending in
   `.private-key.pem` downloads. Do **not** create a client secret: Kyberlift does not use one.
   Store the key outside any repository, readable only by you:

   ```bash
   mkdir -p ~/.kyberlift && mv ~/Downloads/*.private-key.pem ~/.kyberlift/github-app.pem
   chmod 600 ~/.kyberlift/github-app.pem
   ```

   Kyberlift refuses a key file that other users can read. Never paste the key's contents
   anywhere.
3. **Install App** → **Install** on your account → **Only select repositories** → the test
   repository. The installation page should list "Read and write access to code and pull
   requests" under Permissions and the repository under Repository access.

If you add permissions to an app that is already installed, GitHub asks the account owner to
accept them: reload the installation page (Settings → Applications → the app → Configure) and
accept the new permissions before selecting the repository.

## 3. Check the setup

```bash
cd ~/Downloads/kyberlift
export KYBERLIFT_GITHUB_APP_ID=<the Client ID>
export KYBERLIFT_GITHUB_PRIVATE_KEY_FILE=$HOME/.kyberlift/github-app.pem
.venv/bin/kyberlift github status
.venv/bin/python scripts/github_diagnose.py
```

`github status` shows which settings are present and whether the key file is usable, without
printing any values; `configured` is `True` only when the key can be read. `github_diagnose.py`
asks GitHub, as the app, where it is installed and which repositories it can reach. Both are
read-only.

## 4. Open the pull request

In the dashboard at http://127.0.0.1:8000:

1. Register `~/kyberlift-pq-demo` (use the full path) and start a scan.
2. Migration planner → **Preview the diff** → **Approve plan and verify**. It should say Passed.
3. On the verification page, **Choose a GitHub repository**, select the test repository, then
   **Open pull request** and confirm.

Or from the command line (this is the sequence used for the first live pull request):

```bash
PLAN=$(.venv/bin/kyberlift plan ~/kyberlift-pq-demo --format json | python3 -c 'import json,sys; print(json.load(sys.stdin)["plan_id"])')
.venv/bin/kyberlift patch ~/kyberlift-pq-demo -r go-tls-pq-readiness --output-dir /tmp/kl-pr/patch --approve-plan "$PLAN"
.venv/bin/kyberlift verify ~/kyberlift-pq-demo --patch-dir /tmp/kl-pr/patch --output /tmp/kl-pr/evidence.json
.venv/bin/kyberlift github pr ~/kyberlift-pq-demo --patch-dir /tmp/kl-pr/patch --evidence /tmp/kl-pr/evidence.json \
    --github-repo "$(gh api user -q .login)/kyberlift-pq-demo"   # shows the description; add --approve to send it
```

What Kyberlift does on GitHub, and nothing more:

1. Requests an installation token limited to the one repository and to the permissions above.
2. Reads the default branch and checks that its files are byte-identical to the verified originals.
   If anything differs, it stops.
3. Creates blobs, one tree and one commit on top of the default branch, containing the verified
   change and the generated regression tests.
4. Creates a **new** branch `kyberlift/<recipe>-<patch id>`. If that branch exists, it stops.
5. Opens a pull request with the purpose, affected code, diff, standards, verification results,
   limitations, rollback steps and a review checklist.

## Troubleshooting

| Message | Cause and fix |
|---|---|
| `private_key_problem ... cannot be read: No such file or directory` | No key file at that path. Generate one under Credentials → Key pairs and move it as in step 2. |
| `... is readable by other users` | Run `chmod 600` on the key file. |
| `The GitHub App has no contents or pull requests permission` | The app was created without repository permissions. Set them (Permissions & events), save, accept them on the installation, then select the repository. |
| `The GitHub App is not installed on the <owner> account` | Install the app (step 2.3). |
| `... is installed on <owner>, but <repo> is not selected` | Add the repository under Repository access in the installation settings. |
| `Branch kyberlift/... already exists on <owner>/<repo>; it is left untouched.` | A pull request for this exact patch was already opened. Kyberlift never reuses a branch. |
| `<file> on main differs from the verified original` | The repository changed since verification. Pull, then scan, plan, patch and verify again. |

## 5. Optional: webhooks

With a public HTTPS URL that forwards to the API (for example a tunnel), activate the app's
webhook with URL `https://YOUR-HOST/api/v1/github/webhook`, a long random secret, and the events
**Pull request** and **Pull request review**. Start the API with
`KYBERLIFT_GITHUB_WEBHOOK_SECRET` set. Kyberlift then records reviews, merges and closures done by
people on GitHub; deliveries without a valid `X-Hub-Signature-256` are rejected. Without webhooks
everything else works; the dashboard just does not learn that a pull request was merged.

## Security notes

- The private key and webhook secret are read from the environment and a file, never stored in
  the database, logged, or returned by the API.
- Installation tokens are requested per pull request and kept in memory only (they expire after
  one hour).
- The client has no code path for merging, force-pushing, deleting branches, or changing settings;
  tests assert that no such request is ever sent.
- To revoke access, uninstall the app or delete its private key on GitHub.
