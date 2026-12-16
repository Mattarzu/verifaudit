/*
 * Prueba local del informe sintético. Desde la raíz de VerifAudit, en Linux:
 *   deps="$(mktemp -d)"
 *   npm install --prefix "$deps" --ignore-scripts --no-audit --no-fund @sparticuz/chromium@133.0.0 puppeteer-core@24.2.1
 *   NODE_PATH="$deps/node_modules" node tests/check_layout.cjs
 *
 * También acepta la raíz del proyecto como primer argumento. Solo se ejecuta
 * la plantilla propia del proyecto, con datos de la demo local. Chromium usa
 * un perfil nuevo, desconectado y descartable. No requiere puertos abiertos.
 */
'use strict';
const { strict: assert } = require('node:assert');
const { spawnSync } = require('node:child_process');
const { mkdtempSync, rmSync } = require('node:fs');
const { join, resolve } = require('node:path');
const { tmpdir } = require('node:os');
const root = resolve(process.argv[2] || '.');
const widths = [320,360,375,390,410,411,480,600,655,656,720,768,820,890,891,930,1024,1040,1041,1194,1320,1536];

// Todas las comprobaciones de geometría se realizan en el motor de renderizado.
function inspect(domain, variant) {
  const el = id => document.getElementById(id);
  const pick = (key,value) => document.querySelector('[data-'+key+'="'+value+'"]').click();
  pick('domain',domain);
  pick('variant',variant);
  pick('metric','ms');
  const issues = [];
  const data = JSON.parse(el('payload').textContent);
  const alt = data.scenarios.find(s=>s.name===domain).alternative.candidate;
  const fmt = n => n.toLocaleString('es-AR');
  if (!el('alternativeVolume').textContent.includes(fmt(alt.reads)+' SELECT') ||
      !el('alternativeVolume').textContent.includes(fmt(alt.rows_returned)+' filas')) {
    issues.push('Falta el volumen de la alternativa de '+domain);
  }
  const order = data.order_reload;
  const rows = Array.from(el('orderRows').rows);
  if (rows.length!==4 || rows.length!==order.cases.length || rows.some((row,i)=>
      row.cells[1].textContent!==fmt(order.cases[i].before) ||
      row.cells[2].textContent!==fmt(order.cases[i].after))) {
    issues.push('Las filas de persistencia difieren de la prueba');
  }
  for (const id of ['alternativeVolume','orderText','orderRows','reloadNote']) {
    if (!el(id).getBoundingClientRect().height || !el(id).textContent.trim()) {
      issues.push('#'+id+' vacío u oculto');
    }
  }
  if (el('failureBox').hidden!==(variant==='optimized')) {
    issues.push('Contraejemplo inconsistente con la selección');
  }
  const targets = 'html, body, main, header, footer, section, aside, h1, h2, h3, p, .tabs, .row, .scroll, .val, th, td, button, .trace, .dates, .callout, .order, #volumes, #plot';
  for (const box of document.querySelectorAll(targets)) {
    if (!box.clientWidth || box.scrollWidth<=box.clientWidth+1) continue;
    const parent = box.closest('.order, #failureBox, #checks');
    const name = box.id || box.className || box.localName;
    const scope = parent ? (parent.id || parent.className)+' / ' : '';
    issues.push(scope+name+' requiere '+box.scrollWidth+' px, dispone de '+box.clientWidth+' px');
  }
  return issues;
}

async function run() {
  const stage = mkdtempSync(join(tmpdir(),'va-layout-'));
  let browser;
  try {
    Object.assign(process.env,{
      HOME:stage,TMPDIR:stage,XDG_CACHE_HOME:join(stage,'cache'),XDG_CONFIG_HOME:join(stage,'config')
    });
    const cli=spawnSync(process.env.PYTHON || 'python3',
      ['-B','-m','verifaudit','perf','--format','html','--limit','20'],
      {cwd:root,encoding:'utf8',timeout:15000,maxBuffer:1024*1024});
    assert.ifError(cli.error);
    assert.equal(cli.status,0,cli.stderr);
    const chromium = require('@sparticuz/chromium');
    const puppeteer = require('puppeteer-core');
    browser=await puppeteer.launch({
      executablePath:await chromium.executablePath(),args:chromium.args,pipe:true,
      headless:true,userDataDir:join(stage,'profile')
    });
    const page=await browser.newPage();
    const failures=[];
    page.on('pageerror',e=>failures.push(String(e)));
    await page.setOfflineMode(true);
    await page.setContent(cli.stdout,{waitUntil:'load'});
    await page.evaluate(async()=>{
      document.querySelectorAll('details').forEach(d=>d.open=true);
      await document.fonts.ready;
    });
    let total=0;
    for (const width of widths) {
      await page.setViewport({width,height:900});
      for (const domain of ['ranking','catalog']) {
        for (const variant of ['optimized','faulty']) {
          const issues=await page.evaluate(inspect,domain,variant);
          if (issues.length) failures.push([width,domain,variant,...issues].join(' · '));
          total++;
        }
      }
    }
    console.log(total+' vistas revisadas, '+widths.length+' anchos, '+failures.length+' fallas.');
    for(const problem of failures) console.error(problem);
    if(failures.length) process.exitCode=1;
  } finally {
    if(browser) await browser.close();
    rmSync(stage,{recursive:true,force:true});
  }
}
run().catch(e=>{console.error(e);process.exitCode=1;});
