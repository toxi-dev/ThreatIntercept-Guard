/* Compile the official MPL-2.0 public suffix data into ASCII rule sets.
   Original unmodified source is included in src/public_suffix_list.dat. */
const fs=require('node:fs'),path=require('node:path');
const src=fs.readFileSync(path.join(__dirname,'src/public_suffix_list.dat'),'utf8');
const lists={exact:[],wildcard:[],exception:[]};
for(let line of src.split(/\r?\n/)){
  line=line.trim();if(!line||line.startsWith('//'))continue;
  const type=line.startsWith('!')?'exception':line.startsWith('*.')?'wildcard':'exact';
  const domain=line.replace(/^!|^\*\./,'');
  lists[type].push(new URL('https://'+domain).hostname);
}
const body='// Derived data from publicsuffix.org, MPL-2.0. Original source and license bundled.\n'+
  'globalThis.GuardPSL={'+Object.keys(lists).map(k=>k+':new Set('+JSON.stringify(lists[k])+')').join(',')+'};\n';
fs.writeFileSync(path.join(__dirname,'src/psl-data.js'),body);
