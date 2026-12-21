// Gera o latest.json do updater Tauri a partir dos artefatos assinados
// da release (ESP-08): para cada plataforma, a URL do pacote na
// Release e o CONTEUDO do arquivo .sig (assinatura minisign que o
// plugin confere contra a chave publica embutida no app).
// Uso: node scripts/gerar-latest-json.mjs <dir> <tag> <owner/repo>
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, join } from 'node:path';

const [dir, tag, repo] = process.argv.slice(2);
if (!dir || !tag || !repo) {
  console.error('uso: gerar-latest-json.mjs <dir> <tag> <owner/repo>');
  process.exit(2);
}
const versao = tag.replace(/^v/, '');
const arquivos = [];
(function andar(d) {
  for (const e of readdirSync(d, { withFileTypes: true })) {
    const p = join(d, e.name);
    if (e.isDirectory()) andar(p);
    else if (e.isFile()) arquivos.push(p);
  }
})(dir);

function achar(padrao) {
  const f = arquivos.find((a) => padrao.test(basename(a)));
  if (!f) return null;
  const sig = arquivos.find((a) => a === `${f}.sig`);
  if (!sig) throw new Error(`assinatura .sig ausente para ${basename(f)}`);
  return {
    url: `https://github.com/${repo}/releases/download/${tag}/${encodeURIComponent(basename(f))}`,
    signature: readFileSync(sig, 'utf8').trim(),
  };
}

const plataformas = {};
const linux = achar(/\.AppImage$/);
if (linux) plataformas['linux-x86_64'] = linux;
const windows = achar(/-setup\.exe$/);
if (windows) plataformas['windows-x86_64'] = windows;
const darwin = achar(/\.app\.tar\.gz$/);
if (darwin) plataformas['darwin-aarch64'] = darwin;
if (Object.keys(plataformas).length === 0) {
  throw new Error('nenhum artefato de updater assinado encontrado');
}
const manifesto = {
  version: versao,
  notes: `Release ${tag}`,
  pub_date: new Date().toISOString(),
  platforms: plataformas,
};
writeFileSync(join(dir, 'latest.json'), `${JSON.stringify(manifesto, null, 2)}\n`);
console.log(`latest.json ${versao}: ${Object.keys(plataformas).join(', ')}`);
