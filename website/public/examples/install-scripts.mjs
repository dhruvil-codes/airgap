// What do popular install scripts change on a Linux machine? Runs each one in fresh Debian containers and compares
// the disk before and after: once followed by the project's own uninstall commands, once by our cleanup commands.
// These are real installers from the internet. Use a throwaway Linux VM with Docker and Node 22, then:
//   sudo node install-scripts.mjs > install-scripts.json       (add tool ids to run only those)
import { execFileSync, spawn } from 'node:child_process';
import { createSocket } from 'node:dgram';
import { once } from 'node:events';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// `uninstall` holds only commands copied from the project's docs. `handEdit` is true when those docs also tell you
// to remove lines from your shell files yourself.
const TOOLS = [
  { id: 'claude-code', install: 'curl -fsSL https://claude.ai/install.sh | bash', version: '~/.local/bin/claude --version', uninstall: 'rm -f ~/.local/bin/claude\nrm -rf ~/.local/share/claude\nrm -rf ~/.claude\nrm ~/.claude.json' },
  { id: 'codex', install: 'curl -fsSL https://chatgpt.com/codex/install.sh | sh', version: '~/.local/bin/codex --version', uninstall: '' },
  { id: 'opencode', install: 'curl -fsSL https://opencode.ai/v2/install | bash', version: '~/.opencode/bin/opencode --version', uninstall: '~/.opencode/bin/opencode uninstall --force\nrm ~/.opencode/bin/opencode' },
  { id: 'bun', install: 'curl -fsSL https://bun.com/install | bash', version: '~/.bun/bin/bun --version', uninstall: 'rm -rf ~/.bun' },
  { id: 'deno', install: 'curl -fsSL https://deno.land/install.sh | sh', version: '~/.deno/bin/deno --version', uninstall: '~/.deno/bin/deno clean\nrm -rf ~/.deno', handEdit: true },
  { id: 'nvm', install: 'curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.42.0/install.sh | bash', version: '. ~/.nvm/nvm.sh && nvm --version', uninstall: 'rm -rf ~/.nvm', handEdit: true },
  { id: 'fnm', install: 'curl -fsSL https://fnm.vercel.app/install | bash', version: '~/.local/share/fnm/fnm --version', uninstall: 'rm -rf ~/.fnm', handEdit: true },
  { id: 'volta', install: 'curl https://get.volta.sh | bash', version: '~/.volta/bin/volta --version', uninstall: 'rm -rf ~/.volta', handEdit: true },
  { id: 'pnpm', install: 'curl -fsSL https://get.pnpm.io/install.sh | sh -', version: '~/.local/share/pnpm/bin/pnpm --version', uninstall: 'rm -rf ~/.local/share/pnpm\nrm -rf ~/.cache/pnpm ~/.local/state/pnpm ~/.config/pnpm', handEdit: true },
  { id: 'uv', install: 'curl -LsSf https://astral.sh/uv/install.sh | sh', version: '~/.local/bin/uv --version', uninstall: 'export PATH="$HOME/.local/bin:$PATH"\nuv cache clean\nrm -r "$(uv python dir)"\nrm -r "$(uv tool dir)"\nrm ~/.local/bin/uv ~/.local/bin/uvx' },
  { id: 'pyenv', install: 'curl -fsSL https://pyenv.run | bash', version: '~/.pyenv/bin/pyenv --version', uninstall: 'rm -rf ~/.pyenv', handEdit: true },
  { id: 'rust', install: "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y", version: '~/.cargo/bin/rustc --version', uninstall: '~/.cargo/bin/rustup self uninstall -y' },
  { id: 'mise', install: 'curl https://mise.run | sh', version: '~/.local/bin/mise --version', uninstall: '~/.local/bin/mise implode --yes', handEdit: true },
  { id: 'sdkman', install: 'curl -s "https://get.sdkman.io" | bash', version: 'cat ~/.sdkman/var/version', uninstall: 'rm -rf ~/.sdkman', handEdit: true },
  { id: 'homebrew', install: 'NONINTERACTIVE=1 /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"', version: '/home/linuxbrew/.linuxbrew/bin/brew --version', uninstall: 'NONINTERACTIVE=1 /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/uninstall.sh)"' },
  { id: 'airgap', install: 'curl -fsSL https://raw.githubusercontent.com/dhruvil-codes/airgap/main/scripts/install.sh | bash', version: '~/.local/bin/airgap --version', uninstall: '' },
];

const DOCKERFILE = `FROM debian:bookworm-slim
RUN apt-get update -qq && apt-get install -y -qq curl ca-certificates git unzip zip xz-utils procps file sudo strace >/dev/null \\
 && useradd -m -s /bin/bash dev && echo 'dev ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/dev && mkdir /probe
COPY probe.sh /probe/probe.sh
`;

// Root runs strace so that sudo still works for the installer, which itself runs as the ordinary user "dev".
const PROBE = `
cd /home/dev
as_dev() { sudo -u dev -H env SHELL=/bin/bash TERM=dumb bash -c "$1" < /dev/null; }
as_dev 'mkdir -p .ssh .aws; echo DUMMY > .ssh/id_ed25519; echo DUMMY > .aws/credentials; echo dummy=1 > .npmrc; echo DUMMY=1 > .env'
prune=('(' -path /proc -o -path /sys -o -path /dev -o -path /probe -o -path /tmp ')' -prune -o)
files() { find / -xdev "\${prune[@]}" '(' -type f -o -type l ')' -printf '%p\\t%s %T@\\n' | LC_ALL=C sort; }
dirs() { find / -xdev "\${prune[@]}" -type d -print | LC_ALL=C sort; }
paths() { cut -f1 "$1"; }
disk() { du -skx --exclude=/proc --exclude=/sys --exclude=/dev --exclude=/probe --exclude=/tmp / 2>/dev/null | cut -f1; }
shells() { for f in .bashrc .bash_profile .profile .zshrc .zshenv .zprofile .config/fish/config.fish; do [ -f "$f" ] && sed "s#^#$f\\t#" "$f"; done; for f in .config/fish/conf.d/*; do [ -f "$f" ] && sed "s#^#$f\\t#" "$f"; done; }
added() { diff "$1" "$2" | sed -n 's/^> //p' | grep -vP '^[^\\t]*\\t\\s*$'; }
section() { echo "@@$1"; }

files > /probe/f0; dirs > /probe/d0; shells > /probe/s0; k0=$(disk)
t0=$(date +%s%N)
if [ "$MODE" = cleanup ]; then
  as_dev "$INSTALL" > /probe/log 2>&1; code=$?; t1=$(date +%s%N)
  section version; as_dev "$VERSION" 2>&1 | head -3
else
  cd /home/dev
  env -i PATH="$PATH" HOME=/home/dev USER=dev LOGNAME=dev SHELL=/bin/bash TERM=dumb \\
    strace -u dev -f -qq -y -s 300 -e trace=openat,open,execve -o /probe/trace bash -c "$INSTALL" > /probe/log 2>&1 < /dev/null; code=$?; t1=$(date +%s%N)
fi
section exit; echo $code
section ms; echo $(( (t1 - t0) / 1000000 ))
section log; tail -12 /probe/log
files > /probe/f1; dirs > /probe/d1; shells > /probe/s1
section kib; echo $(( $(disk) - k0 ))
section new; LC_ALL=C comm -13 <(paths /probe/f0) <(paths /probe/f1)
section changed; LC_ALL=C join -t $'\\t' /probe/f0 /probe/f1 | awk -F'\\t' '$2 != $3 {print $1}'
section shell; added /probe/s0 /probe/s1
section temp; find /tmp -type f
if [ "$MODE" != cleanup ]; then
  section keys; grep -oE '= [0-9]+</home/dev/(\\.ssh/id_ed25519|\\.aws/credentials|\\.npmrc|\\.env)>' /probe/trace | sort -u
  section sudo; grep -E 'execve\\("[^"]*/sudo"' /probe/trace | grep -vc ' = -1 '
  section checksum; grep -oE 'execve\\("[^"]*/(sha256sum|shasum|sha512sum|openssl|gpg|minisign|cosign)".*' /probe/trace | grep -v ' = -1 ' | sed -E 's/^execve\\("[^"]*\\/([a-z0-9]+)".*/\\1/' | sort -u
fi
# Added after the install, because some installers skip a shell file that already mentions them.
if [ "$MODE" = cleanup ]; then
  printf %s "$OWN" | cat - .bashrc > /probe/rc && cat /probe/rc > .bashrc
  { printf %s "$OWN" | sed "s#^#.bashrc\\t#"; cat /probe/s0; } > /probe/s && mv /probe/s /probe/s0
fi
as_dev "$REMOVE" > /probe/rlog 2>&1; code=$?
section removeexit; echo $code
section removelog; tail -8 /probe/rlog
files > /probe/f2; dirs > /probe/d2; shells > /probe/s2
section left; LC_ALL=C comm -13 <(paths /probe/f0) <(paths /probe/f2)
section leftdirs; LC_ALL=C comm -13 /probe/d0 /probe/d2
section leftshell; added /probe/s0 /probe/s2
section lost; added /probe/s2 /probe/s0
section missing; LC_ALL=C comm -23 <(paths /probe/f0) <(paths /probe/f2)
section syntax; bash -n .bashrc 2>&1 && bash -n .profile 2>&1
section end
`;

// Lines a person might have written about these tools. The cleanup commands must leave them alone.
const OWN_LINES = `# fnm, bun and nvm notes
if [ -n "$BUN_INSTALL$NVM_DIR$VOLTA_HOME$SDKMAN_DIR$PNPM_HOME$FNM_PATH" ]; then
  export MY_TOOLS="$BUN_INSTALL:$NVM_DIR:$VOLTA_HOME:$SDKMAN_DIR"
fi
export MY_PATH="$HOME/bin:$HOME/.opencode/bin:$HOME/.local/bin"
[ -f "$HOME/.local/bin/env" ] && true "$HOME/.local/bin/env"
[ -f "$HOME/.sdkman/bin/sdkman-init.sh" ] && true
`;

// Our own commands. They also delete everything you installed with the tool, plus its settings.
const CLEANUP = {
  'claude-code': String.raw`rm -f ~/.local/bin/claude ~/.claude.json
rm -rf ~/.local/share/claude ~/.local/state/claude ~/.cache/claude ~/.claude`,
  codex: String.raw`rm -f ~/.local/bin/codex
rm -rf ~/.codex
sed -i.bak '/^# >>> Codex installer >>>$/,/^# <<< Codex installer <<<$/d' ~/.bashrc`,
  opencode: String.raw`~/.opencode/bin/opencode uninstall --force
rm -rf ~/.opencode ~/.config/opencode ~/.local/share/opencode ~/.local/state/opencode ~/.cache/opencode
sed -i.bak -e '/^# opencode$/d' -e '\|^export PATH=[^:]*/\.opencode/bin:$PATH$|d' ~/.bashrc`,
  bun: String.raw`rm -rf ~/.bun
sed -i.bak -e '/^# bun$/d' -e '\|^export BUN_INSTALL="$HOME/\.bun"$|d' -e '\|^export PATH="$BUN_INSTALL/bin:$PATH"$|d' ~/.bashrc`,
  deno: String.raw`~/.deno/bin/deno clean
rm -rf ~/.deno`,
  nvm: String.raw`rm -rf ~/.nvm
sed -i.bak -e '\|^export NVM_DIR="$HOME/\.nvm"$|d' -e '\|^\[ -s "$NVM_DIR/.*# This loads nvm|d' ~/.bashrc`,
  fnm: String.raw`rm -rf ~/.local/share/fnm
sed -i.bak -e '/^# fnm$/d' -e '/^FNM_PATH=/,/^fi$/d' ~/.bashrc`,
  volta: String.raw`rm -rf ~/.volta
sed -i.bak -e '\|^export VOLTA_HOME="$HOME/\.volta"$|d' -e '\|^export PATH="$VOLTA_HOME/bin:$PATH"$|d' ~/.bashrc ~/.profile`,
  pnpm: String.raw`rm -rf ~/.local/share/pnpm ~/.local/state/pnpm ~/.cache/pnpm ~/.config/pnpm
sed -i.bak '/^# pnpm$/,/^# pnpm end$/d' ~/.bashrc`,
  uv: String.raw`~/.local/bin/uv cache clean
rm -rf ~/.local/share/uv ~/.config/uv
rm -f ~/.local/bin/uv ~/.local/bin/uvx ~/.local/bin/env ~/.local/bin/env.fish ~/.config/fish/conf.d/uv.env.fish
sed -i.bak '\|^\. "$HOME/\.local/bin/env"$|d' ~/.bashrc ~/.profile ~/.zshrc
grep -q . ~/.zshrc || rm -f ~/.zshrc ~/.zshrc.bak`,
  pyenv: 'rm -rf ~/.pyenv',
  rust: '~/.cargo/bin/rustup self uninstall -y',
  mise: '~/.local/bin/mise implode --yes --config',
  sdkman: String.raw`rm -rf ~/.sdkman
sed -i.bak -e '/^#THIS MUST BE AT THE END OF THE FILE FOR SDKMAN/d' -e '\|^export SDKMAN_DIR="$HOME/\.sdkman"$|d' -e '\|^\[\[ -s "$HOME/\.sdkman/bin/sdkman-init\.sh" \]\]|d' ~/.bashrc`,
  homebrew: String.raw`NONINTERACTIVE=1 /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/uninstall.sh)"
sudo rmdir /home/linuxbrew/.linuxbrew /home/linuxbrew`,
  airgap: String.raw`rm -f ~/.local/bin/airgap
rm -rf ~/.airgap
sed -i.bak '/# airgap installer$/d' ~/.bashrc ~/.bash_profile
grep -q . ~/.bash_profile || rm -f ~/.bash_profile ~/.bash_profile.bak`,
};

const work = mkdtempSync(join(tmpdir(), 'install-scripts-'));
writeFileSync(join(work, 'Dockerfile'), DOCKERFILE);
writeFileSync(join(work, 'probe.sh'), PROBE);
execFileSync('docker', ['build', '-q', '-t', 'install-scripts', work], { stdio: ['ignore', 'ignore', 'inherit'] });

// Containers use this machine as their DNS server, so we see every name they look up.
const bridge = execFileSync('docker', ['network', 'inspect', 'bridge', '-f', '{{(index .IPAM.Config 0).Gateway}}'], { encoding: 'utf8' }).trim();
let lookups = new Set();
const dns = createSocket('udp4');
dns.on('message', (query, from) => {
  const labels = [];
  for (let at = 12; query[at]; at += query[at] + 1) labels.push(query.toString('latin1', at + 1, at + 1 + query[at]));
  lookups.add(labels.join('.').toLowerCase());
  const upstream = createSocket('udp4');
  const timer = setTimeout(() => upstream.close(), 5000);
  upstream.on('message', (answer) => {
    clearTimeout(timer);
    dns.send(answer, from.port, from.address);
    upstream.close();
  });
  upstream.send(query, 53, '1.1.1.1');
});
await new Promise((resolve) => dns.bind(53, bridge, resolve));

async function probe(tool, mode, remove) {
  lookups = new Set();
  const env = { MODE: mode, INSTALL: tool.install, VERSION: tool.version, REMOVE: remove || 'true', OWN: OWN_LINES };
  const args = ['run', '--rm', '--cap-add', 'SYS_PTRACE', '--dns', bridge, ...Object.entries(env).flatMap(([key, value]) => ['-e', `${key}=${value}`]), 'install-scripts', 'bash', '/probe/probe.sh'];
  const child = spawn('docker', args, { stdio: ['ignore', 'pipe', 'inherit'] });
  const chunks = [];
  child.stdout.on('data', (chunk) => chunks.push(chunk));
  const timer = setTimeout(() => child.kill(), 15 * 60_000);
  await once(child, 'close');
  clearTimeout(timer);
  const parts = Object.fromEntries(
    Buffer.concat(chunks).toString().split(/^@@/m).slice(1).map((part) => {
      const [name, ...lines] = part.split('\n');
      return [name, lines.filter(Boolean)];
    }),
  );
  if (!parts.end) throw new Error(`${tool.id} (${mode}) did not finish`);
  return { ...parts, hosts: [...lookups].sort() };
}

const home = (path) => path.replace('/home/dev/', '~/');
// Folders that many programs share. An empty one left behind does no harm, so we don't count it.
const SHARED = ['~/.local', '~/.local/bin', '~/.local/share', '~/.local/state', '~/.cache', '~/.config', '~/.config/fish', '~/.config/fish/conf.d'];
const ownFolders = (paths) => paths.map(home).filter((path) => !SHARED.includes(path));
const shellLines = (lines) =>
  lines.map((line) => {
    const [file, ...text] = line.split('\t');
    return { file: `~/${file}`, line: text.join('\t') };
  });
// The first folders that hold the new files, e.g. ~/.bun or ~/.local/bin.
function folders(paths) {
  const counts = {};
  for (const path of paths.map(home)) {
    const parts = path.split('/').slice(0, -1);
    const deep = parts[1]?.startsWith('.') && ['.local', '.config', '.cache'].includes(parts[1]);
    const key = parts.slice(0, parts[0] === '~' ? (deep ? (parts[2] === 'share' || parts[2] === 'state' ? 4 : 3) : 2) : 4).join('/') || '/';
    counts[key] = (counts[key] ?? 0) + 1;
  }
  return counts;
}

const only = process.argv.slice(2);
const trials = [];
for (const tool of TOOLS.filter((tool) => !only.length || only.includes(tool.id))) {
  console.error(tool.id);
  const a = await probe(tool, 'official', tool.uninstall);
  const cleanup = CLEANUP[tool.id];
  const b = await probe(tool, 'cleanup', cleanup);
  trials.push({
    id: tool.id,
    install: tool.install,
    version: b.version.join(' ').trim(),
    exit: Number(a.exit[0]),
    seconds: Math.round(Number(b.ms[0]) / 100) / 10, // from the run without strace, which slows installs a lot
    diskKiB: Number(a.kib[0]),
    newFiles: a.new.length,
    folders: folders(a.new),
    changedFiles: a.changed.map(home),
    shellLines: shellLines(a.shell),
    tempFiles: a.temp.length,
    hosts: a.hosts,
    fakeKeysOpened: a.keys.map((line) => home(line.replace(/^= \d+<(.*)>$/, '$1'))),
    sudoCalls: Number(a.sudo[0]),
    checksumTools: a.checksum,
    uninstall: tool.uninstall,
    handEdit: Boolean(tool.handEdit),
    uninstallExit: Number(a.removeexit[0]),
    left: { files: a.left.length, sample: a.left.slice(0, 16).map(home), folders: ownFolders(a.leftdirs).slice(0, 16), shellLines: shellLines(a.leftshell) },
    cleanup,
    // sed keeps a .bak copy of each shell file it edits; those are expected.
    cleanupLeft: {
      files: b.left.map(home).filter((path) => !path.endsWith('.bak')).slice(0, 16),
      folders: ownFolders(b.leftdirs).slice(0, 16),
      shellLines: shellLines(b.leftshell),
      lostFiles: b.missing.map(home),
      lostLines: shellLines(b.lost),
      shellErrors: b.syntax,
    },
    cleanupExit: Number(b.removeexit[0]),
    ...(b.removeexit[0] === '0' ? {} : { cleanupLog: b.removelog }),
    ...(a.exit[0] === '0' && b.exit[0] === '0' ? {} : { log: a.log }),
    ...(a.removeexit[0] === '0' ? {} : { uninstallLog: a.removelog }),
  });
}
dns.close();
console.log(
  JSON.stringify(
    {
      measured: new Date().toISOString().slice(0, 10),
      image: 'debian:bookworm-slim',
      arch: execFileSync('uname', ['-m'], { encoding: 'utf8' }).trim(),
      node: process.version,
      trials,
    },
    null,
    2,
  ),
);
