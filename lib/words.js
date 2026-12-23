'use strict';
// Words that say nothing about a person by themselves. Data only, for redaction and for the check behind it.
const split = (s) => s.split(' ');

// A name that is one of these is only taken out where an account or a profile stands.
const COMMON = new Set(split('user users admin administrator administrators test tester guest root owner home pc desktop laptop server client localhost ' +
  'windows microsoft default public system local computer workgroup share shared host path folder mail email other run temp tmp data media program programs file files ' +
  'download downloads documents pictures music videos network internet office work service services security defender account name startup start menu ' +
  'apple google linux ubuntu debian fedora macbook macos mac imac mini azuread builtin library application applications support domain company quarantine left out the and for win dev box lab nas virtual machine new old'));

// Words of paths, products and our own text. A name inside one of them counts only as a whole word.
const HOLDERS = [...COMMON, ...split('programdata program files system32 syswow64 appdata roaming locallow microsoft windowsapps windowspowershell powershell explorer chrome firefox edge ' +
  'launchagents launchdaemons antivirus malware submission signature certificate extension extensions software notepad runtime framework installer uninstall update updater ' +
  'browser process processes parent command connection connections address persistence autostart registry schedule scheduled task tasks login items common opera brave ' +
  'virustotal report evidence detection incorrectly undetected professional enterprise ' +
  'bookmarks marketing generic numeric destination alternate release releases checking tracking working string strings handler island standard customer gaming automatic ' +
  'original engine machine channel scanner planner manager management navigation determined authentic wireless password control controls settings trojan ransomware')];

// Names people have that are ordinary words too: whole words only.
const ORDINARY = new Set(split('mark bill will rose grace faith hope frank rich grant chase drew gene dale glen robin sandy rusty chip buck wade cliff reed sage basil ginger olive hazel violet daisy lily ' +
  'jade amber crystal ruby pearl dawn summer autumn april june august christian miles forest brook lane stone wood woods field fields hill banks rivers lake park parks mill mills miller smith baker cook ' +
  'carter mason taylor turner fisher hunter archer cooper potter walker king knight bishop pope prince duke earl black white brown green gray grey young long short small little wise sharp strong swift ' +
  'bright love moon star snow winter frost rain storm berry cherry rice bean page book word line link tool tools code key keys lock ring bell ball hall wall gate bush rock sand gold silver steel iron ' +
  'power light fast free best good major minor price cash chance victor norman art ray max may sky eve joy ivy pat rob dan sam tom tim ben ken jim don ann ian ali eva lee kim van von'));

module.exports = { COMMON, HOLDERS, ORDINARY };
