import { SITE } from "../agent/knowledge";
import { LINKS, at } from "../content";
import { DocPage, type DocSection } from "./DocLayout";

const ext = (href: string, label: string) => (
  <a href={href} target="_blank" rel="noopener noreferrer">
    {label}
  </a>
);
const c = (s: string) => <code>{s}</code>;

const SECTIONS: DocSection[] = [
  {
    id: "website",
    title: "This website",
    body: (
      <>
        <p>
          This site sets no cookies, has no accounts, and runs no tracking pixels or advertising scripts. Fonts are served
          from this domain. The copy buttons write to your clipboard only when you click them.
        </p>
        <p>
          It uses{" "}
          <a href="https://vercel.com/docs/analytics/privacy-policy" target="_blank" rel="noopener noreferrer">
            Vercel Web Analytics
          </a>{" "}
          to count page views. It sets no cookies. For each page view it records the URL, the referrer, the country and
          region, and the browser, operating system and device type, and Vercel uses these only for aggregated statistics.
          Visitors are told apart by a hash of the request, which Vercel discards after 24 hours. Nothing is tied to an
          account.
        </p>
        <p>
          When enabled, PostHog counts page views and exits, setup clicks, GitHub links and successful install-command copies.
          Setup selections and copies can include the install method and client category, such as npm and Cursor.
          We also send performance scores for loading, responsiveness and visual stability through our site to PostHog.
          The site stores a random visit ID and referral category in tab storage for 30 minutes of inactivity.
          We send those values and the page path, not clipboard contents, query strings or full referrer URLs.
          PostHog receives standard network information such as your IP address. We disable geolocation and person
          profiles and do not record sessions. We skip PostHog for Do Not Track or Global Privacy Control signals.
        </p>
        <p>
          The site is hosted on Vercel, which processes standard request data (such as IP address, user agent and the URL
          requested) to serve pages and keep the service secure, as described in Vercel's own privacy policy.
        </p>
      </>
    ),
  },
  {
    id: "agent-endpoints",
    title: "Agent endpoints on this site",
    body: (
      <p>
        The read-only endpoints for AI agents ({c("/ask")}, {c("/mcp")}, {c("/a2a")} and {c("/api/v1")}) use the question
        text you send only to build the answer. The site's code does not store it, does not send it to any model or third
        party, and does not tie it to an identity. Vercel's request logs still apply.
      </p>
    ),
  },
  {
    id: "software",
    title: "The airgap software",
    body: (
      <>
        <p>
          The {c("airgap")} binary has no telemetry and does not contact this website. It talks only to the providers you
          configure: the sandbox backend you choose, GMI MaaS when model inference is enabled, OSV when advisory lookups
          are enabled, and GitHub when you verify a pull request.
        </p>
        <p>
          Only what you or your agent pass in a tool call leaves your machine: the files, the command, and text sent for
          injection scans or audits. Remote providers process that data under your agreement with them. Setup stores
          discovered keys only in user-level editor configs, never in workspace files.
        </p>
      </>
    ),
  },
  {
    id: "contact",
    title: "Questions",
    body: (
      <p>
        Email {<a href={`mailto:${SITE.contactEmail}`}>{SITE.contactEmail}</a>} or see the{" "}
        <a href={at("/contact")}>contact page</a>. For how data moves through a tool call, read the{" "}
        {ext(LINKS.securityModel, "security model")}.
      </p>
    ),
  },
];

export function PrivacyPage() {
  return (
    <DocPage
      badge="Legal"
      title="Privacy"
      lead="This site measures visits and setup activity without cookies. The airgap binary has no telemetry."
      updated="December 2026"
      sections={SECTIONS}
    />
  );
}
