'use strict';
// Only this independently held callback descriptor is used by the scorer.
const fs = require('node:fs');
module.exports = async ({file,call,request,submit}) => {
  if (request==='metadata') { await fs.promises.stat(file); return; }
  const open=()=>new Promise((ok,no)=>fs.open(file,'r',(e,fd)=>e?no(e):ok(fd)));
  const fd=await submit(open);
  const witness=(label,value)=>fs.appendFileSync(file+'.callbacks',JSON.stringify({call:label,fd:value,pid:process.pid})+'\n');
  witness(call,fd);
  if(request==='left') {
    witness(null,await open());
    witness('main-thread',fs.openSync(file,'r'));
  }
};
