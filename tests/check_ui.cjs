/*
 * Run from the VerifAudit root (or pass that path as argv[2]).
 * npm install --prefix /tmp/va-ui --ignore-scripts --no-audit --no-fund jsdom@26.1.0
 * NODE_PATH=/tmp/va-ui/node_modules node tests/check_ui.cjs
 *
 * No browser or live PR is involved. Python executes only the included demo.
 * JSDOM executes this repository's own generated template. Do not substitute
 * an untrusted report. JSDOM does not validate layout or CSS.
 */
'use strict';
const { strict: assert } = require('node:assert');
const { spawnSync } = require('node:child_process');
const { resolve } = require('node:path');
const { JSDOM, VirtualConsole } = require('jsdom');
const { test } = require('node:test');
const root = resolve(process.argv[2] || '.');
const fixture = 'fixtures/report_diff/';
const base = fixture + 'baseline.json';
const head = fixture + 'head.json';
const anchors = ['--descriptor',fixture+'descriptor.json'];
const same = ['--descriptor',fixture+'descriptor-same.json'];
const labels = {
  NO_REGRESSION:'Sin regresión observada', REGRESSION:'Regresión detectada',
  INVALID:'Evidencia inválida', INCONCLUSIVE:'Sin conclusión'
};

function render(args, expectedExit) {
  const cli = spawnSync(process.env.PYTHON || 'python3',
    ['-B','-m','verifaudit','perf','--format','html',...args],
    {cwd:root,encoding:'utf8',timeout:15000,maxBuffer:1024*1024});
  assert.ifError(cli.error);
  assert.equal(cli.status,expectedExit,cli.stderr);
  assert.equal(cli.stderr,'');
  assert.equal(cli.stdout.includes('__VA_PAYLOAD__'),false);
  return cli.stdout;
}
function check(html, assertions) {
  const errors = [], consoleCapture = new VirtualConsole();
  consoleCapture.on('jsdomError',e=>errors.push(String(e)));
  const downloads = [], revoked = [], blobs = new Map();
  const dom = new JSDOM(html,{
    runScripts:'dangerously', virtualConsole:consoleCapture,
    beforeParse(w) {
      // This test records the exact bytes of each generated download in memory.
      w.Blob = class {
        constructor(parts,opts){ this.text=parts.join(''); this.type=opts.type; }
      };
      w.URL.createObjectURL = blob=>{
        const url='blob:va-test/'+blobs.size;
        blobs.set(url,blob);return url;
      };
      w.URL.revokeObjectURL = url=>revoked.push(url);
      const timeout=w.setTimeout.bind(w);
      w.setTimeout=(fn,ms,...args)=>ms===30000?fn():timeout(fn,ms,...args);
      w.HTMLAnchorElement.prototype.click=function(){
        assert.ok(this.isConnected);
        downloads.push([this.download,this.href]);
      };
    }
  });
  try {
    const w=dom.window, d=w.document;
    const el=k=>d.getElementById(k),txt=k=>el(k).textContent;
    const press=q=>d.querySelector(q).click();
    const payload=JSON.parse(txt('payload'));
    const change=(id,n,event)=>{
      el(id).value=String(n);
      el(id).dispatchEvent(new w.Event(event,{bubbles:true}));
    };
    const exported=()=>{
      const i=downloads.length;
      press('#export');
      assert.equal(downloads.length,i+1);
      const [name,url]=downloads[i], blob=blobs.get(url);
      assert.equal(name,'VerifAudit-rendimiento.json');
      assert.equal(blob.type,'application/json');
      assert.deepEqual(JSON.parse(blob.text),payload);
      assert.equal(revoked[i],url);
      assert.equal(d.querySelectorAll('a[download]').length,0);
    };
    assert.deepEqual(errors,[]);
    assert.equal(txt('globalVerdict'),labels[payload.verdict]);
    assert.equal(d.querySelectorAll('script[src],link[href],iframe,img[src]').length,0);
    assert.equal(d.querySelectorAll('#plot path').length,2);
    assert.equal(d.querySelectorAll('#plot rect').length,100);
    assert.equal(d.querySelectorAll('#observations tr').length,4);
    assertions({w,d,el,txt,press,payload,change,exported});
    assert.deepEqual(errors,[]);
  } finally {dom.window.close();}
}

const configurations=[
 ['sin PR',[],0,null],
 ['PR con regresión',['--pr',base,head,...anchors],1,'REGRESSION'],
 ['PR sin cambio',['--pr',base,base,...same],0,'NO_REGRESSION'],
 ['PR sin descriptor',['--pr',base,head],3,'INCONCLUSIVE'],
 ['PR con ancla incompatible',['--pr',base,head,...same],2,'INVALID'],
];
for(const [title,args,code,verdict] of configurations){
  test(title+' · la exportación conserva el informe original',()=>{
    check(render(args,code),({el,txt,press,payload,exported,d})=>{
      assert.equal(payload.pr?.verdict??null,verdict);
      assert.equal(payload.verdict,verdict||'NO_REGRESSION');
      assert.equal(el('prBox').hidden,!verdict);
      if(verdict){
        assert.equal(txt('prVerdict'),labels[verdict]);
        assert.equal(d.querySelectorAll('#prRows li').length,
          payload.pr.regressions.length+payload.pr.coverage_gaps.length);
        assert.ok(txt('prBody').includes(payload.pr.reason));
      }
      exported();
      press('[data-domain=catalog]');press('[data-variant=faulty]');
      assert.equal(txt('globalVerdict'),labels[payload.verdict]);
      assert.equal(txt('failCount'),'68');
      exported();
    });
  });
}

test('Exploración de dos escenarios y cambios de métrica, acción y cierre',()=>{
  check(render([],0),({el,txt,press,payload,change,d})=>{
    assert.equal(txt('failCount'),'0');
    assert.equal(txt('readsNew'),'100');
    assert.equal(txt('readsOld').replace(/\D/g,''),'1055');
    assert.ok(txt('patterns').includes('ranking.nombre'));
    assert.equal(el('failureBox').hidden,true);
    press('#negative');
    assert.equal(txt('failCount'),'80');
    assert.equal(el('action').value,'21');
    assert.equal(txt('point'),'Diferencia');
    assert.ok(txt('differences').includes('J01'));
    assert.equal(d.querySelectorAll('#differences tbody tr').length,10);
    assert.equal(txt('globalVerdict'),labels.NO_REGRESSION);
    press('[data-domain=catalog]');
    assert.ok(txt('differences').includes('SKU01'));
    assert.equal(txt('failCount'),'68');
    const path=()=>d.querySelector('#plot path').getAttribute('d');
    const before=path();
    press('[data-metric=ms]');assert.notEqual(path(),before);
    change('action',22,'input');assert.equal(txt('point'),'Coincide');
    change('action',100,'input');assert.equal(txt('actionLabel'),'Acción 100 / 100');
    press('#negative');assert.equal(el('failureBox').hidden,true);
    assert.equal(txt('differences').includes('SKU01'),false);
    assert.equal(txt('storeExpected'),'2026-12-14');
    assert.equal(txt('storeActual'),'2026-12-15');
    for(const [i,r] of payload.store_day.cases.entries()){
      change('storeCase',i,'change');
      assert.equal(txt('storeExpected'),r.expected);
      assert.equal(txt('storeActual'),r.actual);
      assert.equal(el('storeActual').dataset.tone,r.strict_accept?'good':'bad');
    }
  });
});

test('Filas devueltas por SELECT y escrituras en ambas variantes de cada escenario',()=>{
  // Con el top 20, el control del catálogo devuelve más filas que la optimización.
  check(render(['--limit','20'],0),({txt,press,payload,exported})=>{
    assert.ok(txt('volumes').includes('Filas devueltas'));
    assert.ok(txt('volumeNote').includes('SELECT instrumentado'));
    assert.ok(txt('volumeNote').includes('filas escaneadas quedan fuera'));
    const catalog=payload.scenarios.find(s=>s.name==='catalog');
    assert.ok(catalog.faulty.candidate.rows_returned>catalog.optimized.candidate.rows_returned);
    for(const s of payload.scenarios){
      press('[data-domain='+s.name+']');
      for(const variant of ['optimized','faulty']){
        press('[data-variant='+variant+']');
        for(const [key,suffix] of [['baseline','Old'],['candidate','New']]){
          const metrics=s[variant][key];
          assert.ok(Number.isInteger(metrics.rows_returned));
          assert.equal(txt('rows'+suffix),metrics.rows_returned.toLocaleString('es-AR'));
          assert.equal(txt('writes'+suffix),metrics.writes.toLocaleString('es-AR'));
        }
      }
    }
    exported();
  });
});

test('El top 1 no evidencia el duplicado y el veredicto queda inconcluso',()=>{
  check(render(['--scenario','ranking','--variant','faulty','--limit','1'],3),
    ({d,txt,el,press,payload})=>{
      assert.equal(payload.verdict,'INCONCLUSIVE');
      assert.equal(txt('failCount'),'0');
      assert.equal(d.querySelector('[data-domain=catalog]').hidden,true);
      assert.equal(txt('quality'),'El error pasó inadvertido');
      assert.equal(el('failureBox').hidden,true);
      press('#negative');assert.equal(txt('globalVerdict'),labels.INCONCLUSIVE);
    });
});

test('La variante defectuosa elegida en la CLI se conserva al explorar',()=>{
  check(render(['--scenario','catalog','--variant','faulty'],1),
    ({d,txt,press,exported})=>{
      assert.equal(txt('globalVerdict'),labels.REGRESSION);
      assert.equal(d.querySelector('[data-domain=ranking]').hidden,true);
      assert.equal(txt('failCount'),'68');
      press('#negative');assert.equal(txt('failCount'),'0');
      assert.equal(txt('globalVerdict'),labels.REGRESSION);
      exported();
    });
});

test('Persistencia al reabrir y costo oculto de la alternativa',()=>{
  check(render([],0),({d,txt,press,payload})=>{
    assert.equal(d.querySelectorAll('#orderRows tr').length,4);
    assert.ok(txt('orderText').includes('P-001'));
    assert.deepEqual([...d.querySelectorAll('#orderRows tr td:last-child')].map(el=>el.textContent),['1','1','1','0']);
    for (const s of payload.scenarios) {
      press('[data-domain='+s.name+']');
      assert.ok(txt('alternativeVolume').includes(s.alternative.candidate.rows_returned.toLocaleString('es-AR')));
    }
  });
});
