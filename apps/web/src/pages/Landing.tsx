import { Link } from "react-router-dom";
import { Code, Diff } from "../ui";

// A real diff produced by `kyberlift patch` for the bundled classical-tls example.
const SAMPLE = `--- a/server.go
+++ b/server.go
@@ -10,6 +10,7 @@
 		MinVersion:   tls.VersionTLS13,
 		CurvePreferences: []tls.CurveID{
+			tls.X25519MLKEM768,
 			tls.X25519,
 			tls.CurveP256,
 		},`;

const STEPS = [
  ["Register a repository", "Point Kyberlift at a directory inside an approved workspace."],
  ["Scan", "A Go parser reads the source. Nothing is built or executed."],
  ["Review findings", "Each finding shows the file, line and code it came from, and what is not known."],
  ["Plan", "Recipes are offered only when every documented precondition holds."],
  ["Preview the diff", "The change is made on a private copy. Your repository is not touched."],
  ["Verify", "Build, vet and handshake tests run on the patched copy and produce an evidence report."],
  ["Open a pull request", "With your GitHub App, a verified change becomes a branch and a pull request for review."],
];

const CAPS = [
  ["Finds cryptography by purpose", "RSA, ECDSA, Ed25519, ECDH, X.509 and TLS key exchange in Go, each classified as signature, encryption or key establishment. An import alone is never counted as usage."],
  ["Exports a CycloneDX 1.7 CBOM", "Validated against the official schema before it is written. Unknown attributes are listed as unknown."],
  ["Rates risk from stated context", "Key exchange and signatures are treated differently. Nothing is critical until you say the data is long-lived and exposed."],
  ["Prepares small, reviewable patches", "Two recipes today: add the hybrid TLS group to a pinned list, and raise a go.mod line that keeps it switched off."],
];

export default function LandingPage() {
  return (
    <div className="mx-auto max-w-5xl px-5 py-12 sm:px-8">
      <section className="grid gap-10 lg:grid-cols-[1.25fr_1fr] lg:items-center">
        <div>
          <h1 className="text-3xl font-semibold leading-tight tracking-tight sm:text-4xl">Find the key exchange a quantum computer could break. Propose the fix as a diff.</h1>
          <p className="mt-5 max-w-[58ch] text-lg text-muted">
            Kyberlift inventories public-key cryptography in Go source, explains what each use is for, and prepares
            a verified, human-reviewed change where a safe one exists.
          </p>
          <div className="mt-7 flex flex-wrap gap-3">
            <Link to="/repositories" className="rounded-sm border border-action bg-action px-4 py-2 font-medium text-action-ink no-underline">Register a repository</Link>
            <Link to="/dashboard" className="rounded-sm border border-line px-4 py-2 font-medium text-text no-underline">Open the dashboard</Link>
          </div>
        </div>
        <figure>
          <Diff text={SAMPLE} />
          <figcaption className="mt-2 text-sm text-muted">
            What a proposed change looks like: one line that adds the hybrid group and keeps the classical ones as fallback.
          </figcaption>
        </figure>
      </section>

      <section className="mt-16">
        <h2 className="text-xl font-semibold">Why migrate</h2>
        <p className="mt-2 max-w-[72ch] text-muted">
          RSA and elliptic-curve cryptography rest on problems a large fault-tolerant quantum computer could solve. No
          such machine is publicly known today, but traffic recorded now can be decrypted later, so key exchange is the
          first thing to move. NIST has standardised replacements: ML-KEM for key establishment (FIPS 203), ML-DSA and
          SLH-DSA for signatures (FIPS 204, 205). They are not interchangeable, and Kyberlift never suggests one for the
          other's job.
        </p>
      </section>

      <section className="mt-12">
        <h2 className="text-xl font-semibold">What it does</h2>
        <dl className="mt-4 grid gap-x-10 gap-y-6 sm:grid-cols-2">
          {CAPS.map(([t, d]) => (
            <div key={t} className="border-l-2 border-line pl-4">
              <dt className="font-medium">{t}</dt>
              <dd className="mt-1 text-sm text-muted">{d}</dd>
            </div>
          ))}
        </dl>
      </section>

      <section className="mt-12">
        <h2 className="text-xl font-semibold">How a migration moves</h2>
        <ol className="mt-4 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {STEPS.map(([t, d], i) => (
            <li key={t} className="rounded-md border border-line bg-panel p-4">
              <p className="font-mono text-sm text-muted">Step {i + 1}</p>
              <p className="mt-1 font-medium">{t}</p>
              <p className="mt-1 text-sm text-muted">{d}</p>
            </li>
          ))}
        </ol>
        <p className="mt-4 max-w-[72ch] text-sm text-muted">
          Kyberlift never merges a change, never pushes to an existing branch and never modifies your local
          repository. Merging is always a person's decision on GitHub.
        </p>
      </section>

      <section className="mt-12 grid gap-8 sm:grid-cols-2">
        <div>
          <h2 className="text-xl font-semibold">Standards it follows</h2>
          <ul className="mt-3 space-y-1.5 text-sm">
            <li><a href="https://csrc.nist.gov/pubs/fips/203/final">NIST FIPS 203, ML-KEM</a></li>
            <li><a href="https://csrc.nist.gov/pubs/fips/204/final">NIST FIPS 204, ML-DSA</a></li>
            <li><a href="https://csrc.nist.gov/pubs/fips/205/final">NIST FIPS 205, SLH-DSA</a></li>
            <li><a href="https://cyclonedx.org/docs/1.7/json/">CycloneDX 1.7 cryptographic bill of materials</a></li>
            <li><a href="https://pkg.go.dev/crypto/tls">Go crypto/tls</a></li>
          </ul>
        </div>
        <div>
          <h2 className="text-xl font-semibold">What it does not claim</h2>
          <p className="mt-3 text-sm text-muted">
            Kyberlift is not certified or validated by anyone. A clean scan does not show a codebase is free of
            vulnerable cryptography: only Go is scanned, and only the patterns its rules know. A verified patch shows
            what a local test peer negotiates, not what your real peers will.
          </p>
        </div>
      </section>

      <section className="mt-12 rounded-md border border-line bg-panel p-5">
        <h2 className="text-xl font-semibold">Get started</h2>
        <p className="mt-2 text-sm text-muted">
          Run <Code>make api</Code> in the project folder, then <Code>npm run dev</Code> in <Code>apps/web</Code>. The
          bundled examples under <Code>examples/go</Code> are already an approved workspace, so you can register
          <Code>examples/go/classical-tls</Code> and follow the steps above.
        </p>
      </section>
    </div>
  );
}
