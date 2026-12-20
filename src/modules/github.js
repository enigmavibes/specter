import { request } from '../core/http.js';

// Public GitHub recon (no key, rate-limited): profile, orgs and top repos.
async function gh(path, timeout) {
  const res = await request('https://api.github.com' + path, { headers: { accept: 'application/vnd.github+json' }, timeout });
  return { status: res.status, json: (() => { try { return JSON.parse(res.body); } catch { return null; } })() };
}

export default {
  name: 'github',
  summary: 'Recon a GitHub user or org: profile, orgs and top repositories',
  usage: 'specter github <user|org>',
  intrusive: false,
  needsTarget: true,

  async run({ target, opts, log, c }) {
    const u = encodeURIComponent(String(target).replace(/^@/, ''));
    const timeout = opts.timeout || 10000;
    log.step(`GitHub recon — ${c.bold(target)}`);

    const { status, json: user } = await gh(`/users/${u}`, timeout);
    if (status === 404) { log.warn('No such GitHub account.'); return { sections: [{ title: `GitHub — ${target}`, summary: 'not found' }] }; }
    if (status === 403) { log.warn('GitHub rate limit hit (unauthenticated). Try again later.'); return { sections: [{ title: `GitHub — ${target}`, summary: 'rate limited' }] }; }
    if (!user) { log.err('unexpected response'); return { sections: [{ title: `GitHub — ${target}`, summary: 'error' }] }; }

    const kv = {
      Login: user.login, Name: user.name || '—', Type: user.type,
      Company: user.company || '—', Location: user.location || '—', Blog: user.blog || '—',
      Email: user.email || '—', Twitter: user.twitter_username || '—',
      'Public repos': user.public_repos, Followers: user.followers, Created: (user.created_at || '').slice(0, 10),
      Bio: user.bio || '—',
    };
    for (const [k, v] of Object.entries(kv)) if (v && v !== '—') log.find(`${k.padEnd(13)} ${c.gray(v)}`);

    // top repos
    const { json: repos } = await gh(`/users/${u}/repos?per_page=100&sort=updated`, timeout);
    const top = Array.isArray(repos) ? repos.filter((r) => !r.fork).sort((a, b) => b.stargazers_count - a.stargazers_count).slice(0, 10) : [];
    const rows = top.map((r) => ({ repo: r.name, stars: r.stargazers_count, lang: r.language || '—', updated: (r.updated_at || '').slice(0, 10), desc: (r.description || '').slice(0, 60) }));
    if (rows.length) { log.plain(''); log.ok(`Top repositories:`); rows.forEach((r) => log.find(`${c.bold(r.repo)} ${c.yellow('★' + r.stars)} ${c.gray(r.lang)}`)); }

    const sections = [{ title: `GitHub — ${user.login}`, kv }];
    if (rows.length) sections.push({ title: 'Top repositories', summary: `${rows.length}`, rows, columns: ['repo', 'stars', 'lang', 'updated', 'desc'] });
    return { sections };
  },
};
