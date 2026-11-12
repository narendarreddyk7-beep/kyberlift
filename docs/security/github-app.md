# Connecting Kyberlift to GitHub

Kyberlift can open a pull request for a migration whose verification PASSED. It authenticates
as a GitHub App that you create and control. It never merges, never pushes to an existing branch,
and never changes repository or branch-protection settings.

## 1. Create a test repository

Use a throwaway repository you own. Because verification only runs Kyberlift's own fixtures, the
repository must contain exactly one fixture and nothing else. Create a new **empty** repository on
GitHub (no README, licence or .gitignore), for example `kyberlift-pq-demo`, then:

```bash
cp -R ~/Downloads/kyberlift/examples/go/classical-tls ~/kyberlift-pq-demo
cd ~/kyberlift-pq-demo
git init -b main && git add . && git commit -m "Classical TLS example"
git remote add origin https://github.com/YOUR-USER/kyberlift-pq-demo.git
git push -u origin main
```

Do not add other files to this folder (on macOS, avoid opening it in Finder, which can create
`.DS_Store`). The `.git` folder is ignored when Kyberlift checks that the code is a known fixture.

## 2. Create the GitHub App

GitHub → Settings → Developer settings → GitHub Apps → **New GitHub App**.

| Field | Value |
|---|---|
| GitHub App name | anything unique, e.g. `kyberlift-YOUR-USER` |
| Homepage URL | any URL, e.g. your test repository |
| Webhook | untick **Active** (a local API on 127.0.0.1 cannot receive webhooks; see step 5) |
| Repository permissions | **Contents: Read and write**, **Pull requests: Read and write**, Metadata: Read-only (always required). Leave everything else at No access. |
| Where can this app be installed | Only on this account |

After creating it:

1. Copy the **Client ID** shown on the app's page.
2. Under *Private keys*, choose **Generate a private key**. A `.pem` file downloads. Store it
   outside any repository and make it readable only by you:

   ```bash
   mkdir -p ~/.kyberlift && mv ~/Downloads/*.private-key.pem ~/.kyberlift/github-app.pem
   chmod 600 ~/.kyberlift/github-app.pem
   ```

   Kyberlift refuses a key file that other users can read.
3. Choose **Install App** → your account → **Only select repositories** → the test repository.

## 3. Start Kyberlift with the app

```bash
cd ~/Downloads/kyberlift
export KYBERLIFT_GITHUB_APP_ID=YOUR_CLIENT_ID
export KYBERLIFT_GITHUB_PRIVATE_KEY_FILE=$HOME/.kyberlift/github-app.pem
KYBERLIFT_WORKSPACES=$HOME/kyberlift-pq-demo make api
```

`.venv/bin/kyberlift github status` shows which settings are present without printing them.

## 4. Open the pull request

In the dashboard at http://127.0.0.1:8000:

1. Register `~/kyberlift-pq-demo` (use the full path) and start a scan.
2. Migration planner → **Preview the diff** → **Approve plan and verify**. It should say Passed.
3. On the verification page, **Choose a GitHub repository**, select the test repository, then
   **Open pull request** and confirm.

Or from the command line:

```bash
.venv/bin/kyberlift plan ~/kyberlift-pq-demo                     # copy the plan id
.venv/bin/kyberlift patch ~/kyberlift-pq-demo -r go-tls-pq-readiness --output-dir /tmp/kl-pr/patch --approve-plan PLAN_ID
.venv/bin/kyberlift verify ~/kyberlift-pq-demo --patch-dir /tmp/kl-pr/patch --output /tmp/kl-pr/evidence.json
.venv/bin/kyberlift github pr ~/kyberlift-pq-demo --patch-dir /tmp/kl-pr/patch --evidence /tmp/kl-pr/evidence.json \
    --github-repo YOUR-USER/kyberlift-pq-demo            # shows the description; add --approve to send it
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
