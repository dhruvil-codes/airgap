import { useEffect, useState, type ReactNode } from "react";
import { ArrowDown, ArrowUp, ArrowUpDown } from "lucide-react";
import data from "../../public/examples/install-scripts.json";
import { at } from "../content";
import { Cmd } from "../pages/DocLayout";
import { guidePath } from "./meta";

type Trial = (typeof data.trials)[number];

const c = (s: string) => <code>{s}</code>;

const TOOLS: Record<string, { name: string; docs?: string; note: ReactNode; warn?: ReactNode }> = {
  airgap: {
    name: "airgap (ours)",
    note: (
      <>
        This is our installer, and it has the most to clean up. It runs {c("airgap setup")}. That found no editor on the
        test machine, so it wrote settings for its default five, plus rules files in the folder where we ran it. It opened
        the {c(".env")} file in that folder too. We tested 0.4.1, which had no uninstall
        command. Version 0.5.0 adds {c("airgap uninstall")}.
      </>
    ),
    warn: (
      <>
        These commands leave {data.trials.find((t) => t.id === "airgap")!.cleanupLeft.files.length} editor and rules files,
        because yours may hold other settings. Open {c("~/.claude.json")}, {c("~/.claude/settings.json")},{" "}
        {c("~/.cursor")}, {c("~/.vscode/mcp.json")}, {c("~/.factory")} and {c("~/.gemini")}, and delete the airgap entries
        by hand. Do the same in {c("AGENTS.md")}, {c("CLAUDE.md")}, {c(".cursorrules")} and{" "}
        {c(".github/copilot-instructions.md")}. If the installer created {c("~/.bash_profile")}, bash skips{" "}
        {c("~/.profile")} at login until you remove it.
      </>
    ),
  },
  bun: {
    name: "Bun",
    docs: "https://bun.com/docs/installation",
    note: <>The docs say to delete {c("~/.bun")}. They don't mention the lines in your shell file, which stay.</>,
  },
  "claude-code": {
    name: "Claude Code",
    docs: "https://code.claude.com/docs/en/setup",
    note: <>It doesn't edit your shell files. The official steps remove every file and leave a few empty folders.</>,
    warn: <>This deletes your settings, login and past sessions. To keep them, leave out {c("~/.claude")} and {c("~/.claude.json")}.</>,
  },
  codex: {
    name: "Codex CLI",
    note: (
      <>
        We found no uninstall steps in OpenAI's docs. A{" "}
        <a href="https://github.com/openai/codex/issues/28575">GitHub issue asking for them</a> has been open since June 2026.
      </>
    ),
    warn: (
      <>
        This deletes your settings, login and past sessions. To keep them, delete {c("~/.codex/packages")} instead of{" "}
        {c("~/.codex")}. Skip the last line if other programs live in {c("~/.local/bin")}, because that block puts the
        folder on your PATH.
      </>
    ),
  },
  deno: {
    name: "Deno",
    docs: "https://docs.deno.com/runtime/getting_started/installation/",
    note: (
      <>
        In a terminal, the installer can offer to edit your shell file. Our test had no terminal, so it didn't. If you said
        yes, delete the line that ends in {c('.deno/env"')} as well.
      </>
    ),
  },
  fnm: {
    name: "fnm",
    docs: "https://github.com/Schniz/fnm#removing",
    note: (
      <>
        The README says to delete {c("~/.fnm")}. On Linux the script now installs to {c("~/.local/share/fnm")}, so following
        the README leaves the program in place.
      </>
    ),
    warn: <>This also deletes the Node.js versions you installed with fnm.</>,
  },
  homebrew: {
    name: "Homebrew",
    docs: "https://github.com/Homebrew/install#uninstall-homebrew",
    note: (
      <>
        It was the only one of the 16 to use {c("sudo")}. It prints the shell lines you need and leaves adding them to you.
        The official script removes every file and leaves two empty folders.
      </>
    ),
    warn: (
      <>
        {c("NONINTERACTIVE=1")} skips the confirmation. Remove it if you want to be asked first. This deletes every package
        you installed with Homebrew.
      </>
    ),
  },
  mise: {
    name: "mise",
    docs: "https://mise.jdx.dev/installing-mise.html#uninstalling",
    note: (
      <>
        One file, and the official command removes it. If you added the {c("mise activate")} line it prints, delete that from
        your shell file yourself.
      </>
    ),
    warn: <>{c("--config")} also deletes your mise settings.</>,
  },
  nvm: {
    name: "nvm",
    docs: "https://github.com/nvm-sh/nvm#uninstalling--removal",
    note: <>Most of its files are its own tests. The README tells you to delete the three shell lines yourself.</>,
    warn: <>This also deletes the Node.js versions you installed with nvm.</>,
  },
  opencode: {
    name: "OpenCode",
    docs: "https://opencode.ai/docs/cli/",
    note: (
      <>
        Its uninstall command keeps your sessions and settings on purpose, and prints one more command that deletes the
        program. The shell lines and a second program file, {c("opencode2")}, stay.
      </>
    ),
    warn: <>This deletes your sessions and settings.</>,
  },
  pnpm: {
    name: "pnpm",
    docs: "https://pnpm.io/uninstall",
    note: (
      <>
        The docs cover all of its folders and tell you to clean your shell file. It read {c("~/.npmrc")}, as{" "}
        <a href="https://pnpm.io/settings/other">its docs say it does</a>. That file can hold registry tokens.
      </>
    ),
    warn: <>This also deletes your global packages and pnpm's shared package store.</>,
  },
  pyenv: {
    name: "pyenv",
    docs: "https://github.com/pyenv/pyenv#uninstalling-pyenv",
    note: <>It prints the shell lines and leaves adding them to you. If you did, delete the {c("pyenv")} lines too.</>,
    warn: <>This also deletes the Python versions you installed with pyenv.</>,
  },
  rust: {
    name: "Rust (rustup)",
    docs: "https://rust-lang.org/tools/install/",
    note: <>The largest install here, and the cleanest exit. Its own command removed every file and both shell lines.</>,
    warn: <>This also deletes programs you installed with {c("cargo install")}.</>,
  },
  sdkman: {
    name: "SDKMAN!",
    docs: "https://sdkman.io/install/#uninstallation",
    note: <>The docs tell you to delete the shell lines yourself.</>,
    warn: <>This also deletes the Java versions and tools you installed with SDKMAN!.</>,
  },
  uv: {
    name: "uv",
    docs: "https://docs.astral.sh/uv/getting-started/installation/#uninstallation",
    note: (
      <>
        It edits files for bash, zsh and fish, and creates them if they don't exist. The official steps don't mention those
        edits, so five files and four lines stay.
      </>
    ),
    warn: (
      <>
        This also deletes tools and Python versions you installed with uv, plus its settings. Other tools with the same kind
        of installer, such as Ruff, can use {c("~/.local/bin/env")} too. Keep it if you have one.
      </>
    ),
  },
  volta: {
    name: "Volta",
    docs: "https://docs.volta.sh/advanced/uninstall",
    note: <>The docs list the shell files to check and tell you to delete the lines yourself.</>,
    warn: <>This also deletes the Node.js versions and packages you installed with Volta.</>,
  },
};

const name = (t: Trial) => TOOLS[t.id].name;
// Alphabetical, with our own tool last.
const order = (t: Trial) => (t.id === "airgap" ? "~" : name(t).toLowerCase());
const count = (n: number, one: string) => `${n.toLocaleString("en-US")} ${one}${n === 1 ? "" : "s"}`;
const size = (kib: number) => (kib >= 1024 * 1000 ? `${(kib / 1024 / 1024).toFixed(1)} GB` : `${Math.round(kib / 1024)} MB`);
const leftTotal = (t: Trial) => (t.uninstall ? t.left.files + t.left.shellLines.length + (t.left.folders.length ? 0.5 : 0) : Infinity);
function left(t: Trial) {
  if (!t.uninstall) return "No official steps";
  const lines = t.left.shellLines.length;
  const parts = [lines && count(lines, "shell line") + (t.handEdit ? " to delete by hand" : ""), t.left.files && count(t.left.files, "file")];
  return parts.filter(Boolean).join(", ") || (t.left.folders.length ? "Empty folders" : "Nothing");
}

type Column = { key: string; label: string; cell: (t: Trial) => ReactNode; value: (t: Trial) => number | string };
const COLUMNS: Column[] = [
  { key: "name", label: "Tool", cell: (t) => <a href={`#${t.id}`}>{name(t)}</a>, value: order },
  { key: "time", label: "Time", cell: (t) => `${t.seconds} s`, value: (t) => t.seconds },
  { key: "disk", label: "Disk", cell: (t) => size(t.diskKiB), value: (t) => t.diskKiB },
  { key: "files", label: "New files", cell: (t) => t.newFiles.toLocaleString("en-US"), value: (t) => t.newFiles },
  { key: "shell", label: "Shell lines", cell: (t) => t.shellLines.length || "None", value: (t) => t.shellLines.length },
  { key: "left", label: "Left after uninstall", cell: left, value: leftTotal },
];

function ResultsTable() {
  const [sort, setSort] = useState({ key: "name", down: false });
  // The headings start as plain text, for the Markdown copy of this page and for readers without JavaScript.
  const [ready, setReady] = useState(false);
  useEffect(() => setReady(true), []);
  const { value } = COLUMNS.find((column) => column.key === sort.key)!;
  const rows = [...data.trials].sort((a, b) => {
    const [x, y] = [value(a), value(b)];
    return (x < y ? -1 : x > y ? 1 : 0) * (sort.down ? -1 : 1);
  });
  return (
    <div className="doc-table scripts-table" tabIndex={0} role="region" aria-label="Results for each install script">
      <table>
        <thead>
          <tr>
            {COLUMNS.map(({ key, label }) => {
              const active = sort.key === key;
              const Icon = active ? (sort.down ? ArrowDown : ArrowUp) : ArrowUpDown;
              return (
                <th key={key} scope="col" aria-sort={active ? (sort.down ? "descending" : "ascending") : undefined}>
                  {ready ? (
                    <button type="button" onClick={() => setSort({ key, down: active ? !sort.down : key !== "name" })}>
                      {label}
                      <Icon size={12} strokeWidth={2} aria-hidden="true" />
                    </button>
                  ) : (
                    label
                  )}
                </th>
              );
            })}
          </tr>
        </thead>
        <tbody>
          {rows.map((t) => (
            <tr key={t.id}>
              {COLUMNS.map(({ key, cell }) => (
                <td key={key}>{cell(t)}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function ToolReport({ trial: t }: { trial: Trial }) {
  const { docs, note, warn } = TOOLS[t.id];
  const files = [...new Set(t.shellLines.map((l) => l.file))];
  const folders = Object.keys(t.folders).filter((f) => f !== "~");
  return (
    <div className="scripts-tool">
      <h3 id={t.id}>{name(t)}</h3>
      <p>
        {note}
        {docs && (
          <>
            {" "}
            <a href={docs}>Official steps</a>.
          </>
        )}
      </p>
      <p>
        Version {/\d+\.\d+(\.\d+)?/.exec(t.version)![0]} added {count(t.newFiles, "file")} in{" "}
        {folders.map((f, i) => (
          <span key={f}>
            {i > 0 && (i === folders.length - 1 ? " and " : ", ")}
            {c(f)}
          </span>
        ))}
        .{files.length > 0 && <> It added these lines to your shell files:</>}
      </p>
      {files.length > 0 && (
        <Cmd copy={false}>
          {files.map((f) => [`# ${f}`, ...t.shellLines.filter((l) => l.file === f).map((l) => l.line)].join("\n")).join("\n\n")}
        </Cmd>
      )}
      <p>
        <strong>Remove it.</strong> {warn}
      </p>
      <Cmd>{t.cleanup}</Cmd>
    </div>
  );
}

export function InstallScripts() {
  const others = data.trials.filter((t) => t.id !== "airgap");
  const edits = others.filter((t) => t.shellLines.length);
  const byName = [...data.trials].sort((a, b) => (order(a) < order(b) ? -1 : 1));
  return (
    <>
      <ResultsTable />
      <p>
        Pick a tool for the exact lines it adds and commands that remove all of it. "Shell lines" are lines added to files
        such as {c("~/.bashrc")}, which run each time you open a terminal. "To delete by hand" means the project's docs tell
        you to remove them yourself.
      </p>
      <p>
        {c("curl … | bash")} takes one line to install a tool. Removing the tool is harder, because the script may have
        edited your shell files and written to folders you never saw. We ran {data.trials.length} popular install scripts on
        a clean Linux machine and recorded every file they added. Then we followed each project's own uninstall steps to see
        what stayed.
      </p>

      <h3>What we found</h3>
      <ul>
        <li>
          Apart from ours, {edits.length} of the {others.length} scripts edited shell files. Only Rust's uninstaller took its
          lines out again.
        </li>
        <li>Bun, uv and OpenCode leave shell lines behind, and their uninstall docs don't say so.</li>
        <li>fnm's README tells you to delete the wrong folder. Codex has no uninstall steps that we could find.</li>
        <li>
          Homebrew was the only one to use {c("sudo")}. None of them added a program that starts by itself, and none opened
          the fake SSH and AWS keys we left in the home folder.
        </li>
      </ul>

      <h3>Before you remove a tool</h3>
      <p>
        The commands below delete the tool and everything you installed with it. We ran each set on a fresh install. Apart
        from airgap's, they left no files and no shell lines. We also put lines of our own that mention these tools in{" "}
        {c("~/.bashrc")}, and the commands left them alone. On your computer, check these first:
      </p>
      <ul>
        <li>
          They edit bash files. If you use zsh, which is the default on a Mac, look in {c("~/.zshrc")} instead. The lines can
          differ a little there.
        </li>
        <li>
          {c("sed -i.bak")} saves a copy next to each file it edits, such as {c("~/.bashrc.bak")}. Open a new terminal, check
          that it works, then delete the copy.
        </li>
        <li>They assume the default folders. If you chose another folder when you installed the tool, change the path.</li>
      </ul>

      {byName.map((t) => (
        <ToolReport key={t.id} trial={t} />
      ))}

      <h3>Check a script that isn't here</h3>
      <p>
        If you have Docker, you can see what any install script changes without running it on your own machine. Start a
        throwaway container, run the script inside it, then leave with {c("exit")}:
      </p>
      <Cmd>{`docker run -it --name try-install debian:bookworm bash -c "apt-get update && apt-get install -y curl ca-certificates git unzip && bash"`}</Cmd>
      <p>
        {c("docker diff")} then lists the files that were added (A) or changed (C). {c("grep /root")} shows only the home
        folder, because the full list also has the packages from the first step. Run it without {c("grep")} to see changes
        elsewhere, such as {c("/usr/local/bin")}. The second command deletes the container.
      </p>
      <Cmd>{`docker diff try-install | grep /root\ndocker rm try-install`}</Cmd>
      <p>
        A container shares your computer's kernel, so use a virtual machine for a script you think is hostile. airgap can{" "}
        <a href={at(guidePath("test-untrusted-repo-safely"))}>run untrusted code in one</a> for your coding agent.
      </p>

      <h3>How we tested, and what this doesn't show</h3>
      <p>
        We tested on 30 December 2026 with Debian 12 on a 64-bit Intel or AMD machine. Each script ran as a normal user in a
        fresh container. We compared the disk before and after, and logged every file the script opened. A second fresh
        container tested our cleanup commands. The test script ran on Node {data.node}.
      </p>
      <ul>
        <li>We tested Linux with bash. macOS, Windows and zsh can differ.</li>
        <li>
          No one was there to answer questions, so installers that ask before editing your shell file didn't edit it.
        </li>
        <li>We removed each tool right after installing it. A tool you have used for months will have more files.</li>
        <li>Times come from one run on a fast connection. Install scripts change often, so results can too.</li>
        <li>This shows what the scripts did that day. It isn't a safety rating.</li>
      </ul>
      <p>
        Read the <a href={at("/examples/install-scripts.mjs")} download>test script</a> and the{" "}
        <a href={at("/examples/install-scripts.json")}>raw results</a>. To repeat it, use a Linux VM that you can delete, with
        Docker and Node installed.
      </p>
      <Cmd>{`curl -O https://www.useairgap.dev/examples/install-scripts.mjs\nsudo node install-scripts.mjs > install-scripts.json`}</Cmd>
    </>
  );
}
