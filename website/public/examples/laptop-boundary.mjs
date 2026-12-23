// Minimal helper to reproduce the laptop-boundary marker check locally
// and print the exact airgap_sandbox_run JSON inputs (1-file test + 2-file positive control).
// Uses harmless plain-text markers, never real credentials.
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const dir = mkdtempSync(join(tmpdir(), "airgap-boundary-"));
const pub = "marker shared-one\n";
const host = "marker host-two\n";

try {
  writeFileSync(join(dir, "public-note.txt"), pub);
  writeFileSync(join(dir, "host-only.txt"), host);

  const localRead = {
    public: readFileSync(join(dir, "public-note.txt"), "utf8").trim(),
    host: readFileSync(join(dir, "host-only.txt"), "utf8").trim(),
  };

  const inspectCmd =
    'uname -s; ls -1; echo "---public---"; cat public-note.txt 2>&1 || true; echo "---host---"; cat host-only.txt 2>&1 || true';

  console.log(
    JSON.stringify(
      {
        local_read: localRead,
        remote_one_file_input: {
          files: { "public-note.txt": pub },
          command: inspectCmd,
        },
        remote_positive_control_input: {
          files: { "public-note.txt": pub, "host-only.txt": host },
          command: inspectCmd,
        },
      },
      null,
      2
    )
  );
} finally {
  rmSync(dir, { recursive: true, force: true });
}
