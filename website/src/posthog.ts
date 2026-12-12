import posthog from "posthog-js";

const token = import.meta.env.VITE_PUBLIC_POSTHOG_PROJECT_TOKEN;
const host = import.meta.env.VITE_PUBLIC_POSTHOG_HOST;

function missing(name: string) {
  const message = `${name} variable required by PostHog is missing or un-configured, this causes events to be silently missed. This error stops appearing once ${name} is configured`;
  if (import.meta.env.DEV) throw new Error(message);
}

// Init is browser-only: the window guard keeps the SSR prerender from running it. Only call posthog from event handlers and effects.
if (typeof window !== "undefined") {
  if (!token) missing("VITE_PUBLIC_POSTHOG_PROJECT_TOKEN");
  else if (!host) missing("VITE_PUBLIC_POSTHOG_HOST");
  else {
    posthog.init(token, {
      api_host: host,
      defaults: "2025-05-24",
      // Error tracking: report uncaught errors and unhandled promise rejections.
      capture_exceptions: {
        capture_unhandled_errors: true,
        capture_unhandled_rejections: true,
        capture_console_errors: false,
      },
      // Structured logs via posthog.logger only; console autocapture stays off so the app's own logs are not exported.
      logs: {
        serviceName: "airgap-website",
        environment: import.meta.env.MODE,
      },
    });
    posthog.logger.info("site_loaded", { path: window.location.pathname });
  }
}

export default posthog;
