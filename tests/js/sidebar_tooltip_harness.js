'use strict';
const assert = require('assert/strict');
const fs = require('fs');
const vm = require('vm');
const listeners = {};
const label = {textContent:'Strefy'};
const attrs = {'aria-describedby':'existing-hint'};
const events = {};
const link = {
    title:'', querySelector:()=>label,
    hasAttribute:k=>k in attrs, getAttribute:k=>attrs[k]||null,
    setAttribute:(k,v)=>{attrs[k]=v;}, removeAttribute:k=>{delete attrs[k];},
    addEventListener:(k,fn)=>{events[k]=fn;},
    getBoundingClientRect:()=>({top:690,bottom:738,right:790,height:48})
};
let expanded=false;
const sidebar={querySelectorAll:()=>[link],classList:{contains:()=>expanded},addEventListener:(k,fn)=>{listeners['sidebar:'+k]=fn;}};
let tip;
const doc={readyState:'loading',body:{appendChild:e=>{tip=e;}},createElement:()=>({hidden:true,offsetWidth:112,offsetHeight:38,style:{},setAttribute(){}}),addEventListener:(k,fn)=>{listeners['document:'+k]=fn;}};
const win={innerWidth:800,innerHeight:700,addEventListener:(k,fn)=>{listeners['window:'+k]=fn;}};
vm.runInNewContext(fs.readFileSync('router/api/static/js/sidebar-toggle.js','utf8'),{window:win,document:doc});
win.GadnetSidebar.initTooltips(sidebar);
let passed=0;function check(c,m){assert(c,m);passed++;}
check(attrs['aria-label']==='Strefy','translated hidden labels remain accessible');
events.mouseenter();check(!tip.hidden&&tip.textContent==='Strefy','hover displays the section name');
check(tip.style.left==='680px'&&tip.style.top==='654px','tooltip fits both viewport edges');
check(attrs['aria-describedby']==='existing-hint sidebar-nav-tooltip','existing accessibility description is preserved');
events.mouseleave();check(tip.hidden&&attrs['aria-describedby']==='existing-hint','leaving hides only this tooltip');
events.focus();check(!tip.hidden,'keyboard focus shows the label');
listeners['document:keydown']({key:'Escape'});check(tip.hidden,'Escape dismisses it');
events.focus();listeners['sidebar:scroll']();check(tip.hidden,'scroll clears old coordinates');
expanded=true;events.mouseenter();check(tip.hidden,'expanded menu needs no duplicate label');
expanded=false;win.innerWidth=390;events.mouseenter();check(tip.hidden,'mobile menu keeps its existing labels');
win.innerWidth=800;events.mouseenter();events.click();check(tip.hidden,'click hides the tooltip before navigation');
console.log(`${passed} passed, 0 failed`);
