"use strict";

const $policy = id => document.getElementById(id);
const labels={
  "sign-in":"Sign in","request":"Normal request","sensitive":"Sensitive action",
  "reauthenticate":"Reauthenticate","password-change":"Change password","sign-out":"Sign out",
  "sign-out-all":"Sign out all devices","allowed":"Allowed","no-session":"No session","idle-expired":"Idle expired",
  "absolute-expired":"Absolute expired","revoked":"Revoked","reauth-required":"Reauthentication required"
};
const example={
  version:1,policy:{idle:20,absolute:90,fresh:10,revokeOthers:true},
  timeline:[
    {minute:0,device:"Laptop",action:"sign-in",expect:"allowed"},
    {minute:2,device:"Phone",action:"sign-in",expect:"allowed"},
    {minute:10,device:"Laptop",action:"sensitive",expect:"reauth-required"},
    {minute:11,device:"Laptop",action:"reauthenticate",expect:"allowed"},
    {minute:12,device:"Laptop",action:"password-change",expect:"allowed"},
    {minute:13,device:"Phone",action:"request",expect:"revoked"},
    {minute:32,device:"Laptop",action:"request",expect:"idle-expired"}
  ]
};
let output;
function hideResults(){
  $policy("results").hidden=true;
  $policy("export").disabled=true;
  $policy("error").textContent="";
}
function append(event){
  const row=document.createElement("fieldset");
  row.className="event";
  const legend=document.createElement("legend");
  row.append(legend);
  for(const [key,label,options] of [
    ["minute","Minute",null],["device","Device",null],["action","Action",SessionPolicy.events],
    ["expect","Expected outcome",["",...SessionPolicy.outcomes]]
  ]){
    const wrapper=document.createElement("label");
    wrapper.textContent=label;
    const el=document.createElement(options?"select":"input");
    el.name=key;
    if(options) for(const value of options)el.add(new Option(labels[value]||"Any outcome",value));
    else{
      el.required=true;
      if(key==="minute"){el.type="number";el.min="0";el.max="1000000";}
      else el.maxLength=40;
    }
    el.value=event[key]??"";
    wrapper.append(el);
    row.append(wrapper);
  }
  const remove=document.createElement("button");
  remove.type="button";
  remove.className="secondary";
  remove.textContent="Remove";
  remove.addEventListener("click",()=>{row.remove();renumber();hideResults();});
  row.append(remove);
  $policy("events").append(row);
}
function renumber(){
  const rows=[...$policy("events").children];
  rows.forEach((row,i)=>{
    row.querySelector("legend").textContent="Event "+(i+1);
    const remove=row.querySelector("button");
    remove.disabled=rows.length<=1;
    remove.setAttribute("aria-label","Remove event "+(i+1));
  });
  $policy("add").disabled=rows.length>=100;
}
function read(){
  const policy=Object.fromEntries(["idle","absolute","fresh"].map(key=>[key,$policy(key).valueAsNumber]));
  policy.revokeOthers=$policy("revoke").checked;
  const timeline=[...$policy("events").children].map(row=>{
    const el=key=>row.querySelector('[name="'+key+'"]');
    return {minute:el("minute").valueAsNumber,device:el("device").value.trim(),action:el("action").value,expect:el("expect").value};
  });
  return {version:1,policy,timeline};
}
function load(scenario){
  if(!scenario||scenario.version!==1||!scenario.policy)throw new Error("Choose a version 1 Session Policy Lab export.");
  SessionPolicy.evaluate(scenario.policy,scenario.timeline);
  hideResults();
  for(const key of ["idle","absolute","fresh"])$policy(key).value=scenario.policy[key];
  $policy("revoke").checked=scenario.policy.revokeOthers;
  $policy("events").replaceChildren();
  scenario.timeline.forEach(append);
  renumber();
  run();
}
function run(){
  hideResults();
  try{
    const scenario=read();
    const results=SessionPolicy.evaluate(scenario.policy,scenario.timeline);
    output={...scenario,results};
    const assertions=results.filter(r=>r.match!==null);
    const failures=assertions.filter(r=>!r.match);
    $policy("summary").textContent=assertions.length?(assertions.length-failures.length)+" of "+assertions.length+" expectations met.":"No expectations specified.";
    $policy("outcomes").replaceChildren(...results.map(result=>{
      const row=document.createElement("li");
      row.textContent=[result.minute+" min",result.device,labels[result.action],labels[result.outcome]].join(" · ");
      if(result.match===false){row.className="mismatch";row.textContent+=". Expected "+labels[result.expect]+".";}
      return row;
    }));
    $policy("results").hidden=false;
    $policy("export").disabled=false;
  }catch(error){$policy("error").textContent=error.message;}
}
$policy("policy-form").addEventListener("submit",event=>{event.preventDefault();run();});
$policy("policy-form").addEventListener("input",hideResults);
$policy("sample").onclick=()=>load(example);
$policy("add").onclick=()=>{
  const last=$policy("events").lastElementChild;
  append({minute:last?.querySelector('[name="minute"]').value||0,device:"",action:"request"});
  renumber();
  hideResults();
  $policy("events").lastElementChild.querySelector('[name="device"]').focus();
};
$policy("import").onchange=async event=>{
  const file=event.target.files[0];
  if(!file)return;
  try{
    if(file.size>200000)throw new Error("Choose a JSON file under 200 KB.");
    load(JSON.parse(await file.text()));
  }catch(error){hideResults();$policy("error").textContent=error.message;}
  finally{event.target.value="";}
};
$policy("export").onclick=()=>{
  const url=URL.createObjectURL(new Blob([JSON.stringify(output,null,2)],{type:"application/json"}));
  const link=document.createElement("a");
  link.href=url;
  link.download="session-policy-scenario.json";
  link.click();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
};
load(example);
