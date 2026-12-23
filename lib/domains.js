'use strict';
// Names of sites in text nobody checked, and a way to write them that no forum, mail program or editor turns into a
// link: hxxps://evil[.]invalid.
//   DOMAIN                         source of a pattern (flags giu) for a name of a site
//   defang(text, { fileName })     `fileName`: the text is the name of a program file

// every country code, and the general endings seen most; a few of them are endings of files too
const COUNTRIES = 'ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bm bn bo br bs bt bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg er es et eu ' +
  'fi fj fk fm fo fr ga gb gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ' +
  'ma mc me mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pm pn pr pt pw qa re ro ru rw sa sb sc sd se sg si sj sk sl sm sn sr ss st su sv sx sy sz ' +
  'tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug uk us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw';
const GENERAL = 'com net org edu gov mil int info biz name pro mobi asia jobs travel arpa onion bit example invalid test localhost xyz top site online shop store club website space tech live life world today news blog cloud host hosting ' +
  'press fun icu vip win bid loan work works men party review science stream trade date download racing accountant cricket faith webcam click link help support services solutions systems network email chat social media group agency ' +
  'digital software games game guru ninja rocks expert center company business finance money bank market sale deals cheap discount gift gifts pics photo photos video tube cam sex porn adult dating casino bet poker one plus dev page new art design ' +
  'studio academy school community team zone buzz bar cafe pizza beer wtf lol ink red blue pink black green gold cyou cfd sbs rest quest monster beauty hair skin makeup autos boats homes yachts lat bond uno ltd inc llc gmbh goog google';
const BOTH = 'sh py pl md rs ps app zip mov so'; // also endings of files
const ENDING = `(?:${[COUNTRIES, GENERAL, BOTH].join(' ').split(' ').join('|')}|xn--[a-z0-9-]{2,59})`;
const LABEL = '[\\p{L}\\p{N}](?:[\\p{L}\\p{N}_-]{0,61}[\\p{L}\\p{N}])?';
const DOT = '[.\\uff0e\\u3002\\uff61]'; // the wide ones are read as a dot by browsers
const DOMAIN = `(?<![\\p{L}\\p{N}])(?:${LABEL}${DOT}){1,10}${ENDING}(?![\\p{L}\\p{N}_-]|${DOT}[\\p{L}\\p{N}])`;

const FILE_TOO = new RegExp(`\\.(?:${BOTH.split(' ').join('|')})$`, 'i');
const SITES = new RegExp(DOMAIN, 'giu');
const WWW = /(?<![\p{L}\p{N}])www[.\uff0e\u3002\uff61](?=[\p{L}\p{N}])[^\s"'<>|/\\:]*/giu;
const SCHEME = /([a-z][a-z0-9+.-]{1,30}):(\/\/|\\\\)([^\s"'<>|/\\?#]*)/gi;
const OPENS = /(?<![\p{L}\p{N}])(mailto|javascript|vbscript|data|magnet|tel|sms|xmpp|skype):(?=[^\s\\])/giu;
// how antivirus makers write a family with its variant: Trojan:Win32/Name.AB!ml
const FAMILY = /^[A-Z][A-Za-z]+:[A-Za-z0-9]+\/[\w-]+\.[A-Z]{1,3}(?:![\w-]+)?$/;

const dots = (s) => s.replace(/(?<!\[)[.\uff0e\u3002\uff61](?!\])/g, '[.]');
const SCHEMES = { http: 'hxxp:', https: 'hxxps:', ftp: 'fxp:', ftps: 'fxps:' };

function defang(text, { fileName = false } = {}) {
  if (FAMILY.test(text) && !/\.com$/i.test(text)) return text;
  return text
    .replace(SCHEME, (all, scheme, slashes, host) => `${SCHEMES[scheme.toLowerCase()] || (/^(?:hxxps?|fxps?)$/i.test(scheme) ? `${scheme}:` : `${scheme}[:]`)}${slashes}${dots(host)}`)
    .replace(WWW, dots)
    // `run.sh` behind a folder, or as the name of the program itself, is a file
    .replace(SITES, (site, at, all) => (FILE_TOO.test(site) && (fileName || (/[\\/]/.test(all[at - 1] || '') && !/^[\\/]{2}$/.test(all.slice(Math.max(0, at - 2), at)))) ? site : dots(site)))
    .replace(OPENS, '$1[:]');
}

module.exports = { DOMAIN, FILE_TOO, defang };
