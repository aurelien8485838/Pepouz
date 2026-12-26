#!/usr/bin/env python3
"""Static source-policy checks, not UI instrumentation or a TalkBack certification."""
import csv
import collections
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAIN = ROOT / 'app/src/main'
JAVA = MAIN / 'java/fr/pepouz/app'
RES = MAIN / 'res'

def source(name):
    return (JAVA / (name + '.java')).read_text()

def contrast(a, b):
    def lum(s):
        rgb = [int(s[i:i+2],16)/255 for i in (1,3,5)]
        return sum(w*(c/12.92 if c <= .04045 else ((c+.055)/1.055)**2.4) for w,c in zip((.2126,.7152,.0722),rgb))
    low, high = sorted((lum(a), lum(b)))
    return (high+.05)/(low+.05)

class UiPolicy(unittest.TestCase):
    def test_j3_diagnostic_summary_does_not_render_full_report(self):
        s=source('TestCenterActivity')
        self.assertIn('result=text(l,"",14)',s)
        self.assertNotIn('result.setText(automatic)',s)
        self.assertNotIn('result.setTextIsSelectable(true)',s)
        self.assertIn('private void renderCampaignSummary()',s)
        self.assertIn('content.setText(output.preview)',s)
        self.assertIn('AuditExport.prepare(action,text,structured)',s)

    def test_audit_progress_uses_real_phases_and_start_feedback(self):
        s=source('TestCenterActivity')
        self.assertIn('campaignProgress.setMax(8)',s)
        self.assertIn('campaignProgress.setProgress(number-1)',s)
        self.assertIn('running&&!cancelling',s)
        self.assertIn('setRunning(true);campaignStatus.setText(R.string.ui_audit_starting)',s)
        self.assertEqual([s.count(f'phase({i},') for i in range(1,9)],[1]*8)

    def test_audit_disabled_exports_explain_reason(self):
        s=source('TestCenterActivity')
        self.assertIn('reportAvailability.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE)',s)
        state=s.split('private void updateReportButtons()',1)[1].split('}',1)[0]
        for marker in ('!running&&!preparingReport&&pendingExport==null&&completedReport!=null','reportAvailability.setVisibility(enabled?View.GONE:View.VISIBLE)','running?R.string.ui_audit_wait_tests','preparingReport?R.string.ui_audit_wait_preparation:pendingExport!=null?R.string.ui_audit_wait_destination:R.string.ui_audit_no_tests'):
            self.assertIn(marker,state)

    def test_destructive_dialog_only_styles_positive_action(self):
        root=ET.parse(RES/'values/pepouz_dialog_roles.xml').getroot()
        theme=root.find("style[@name='PepouzDestructiveDialog']")
        self.assertEqual(theme.get('parent'),'PepouzDialogTheme')
        self.assertEqual({i.get('name'):i.text for i in theme.findall('item')},
                         {'android:buttonBarPositiveButtonStyle':'@style/PepouzDestructiveAction'})
        action=root.find("style[@name='PepouzDestructiveAction']")
        self.assertEqual(action.get('parent'),'PepouzDialogAction')
        self.assertEqual(action.find("item[@name='android:textColor']").text,'@color/pepouz_dialog_destructive_action')
        t=source('TestCenterActivity')
        self.assertEqual(t.count('new AlertDialog.Builder(this,R.style.PepouzDestructiveDialog)'),2)
        for title in ('ui_replace_report','ui_clear_report'):
            self.assertIn('new AlertDialog.Builder(this,R.style.PepouzDestructiveDialog).setTitle(R.string.'+title+')',t)
        self.assertNotIn('PepouzDestructiveDialog',source('MainActivity')+source('SecurityDiagnosticActivity'))
        self.assertIn('setPositiveButton("Remplacer",(d,w)->startEndurance(minutes))',t)
        self.assertIn('setNegativeButton("Annuler",null).setPositiveButton("Effacer"',t)

    def test_shared_native_style(self):
        for name in ('MainActivity','TestCenterActivity'):
            self.assertIn('BrandUi.content(scroll)',source(name))
            self.assertIn('BrandUi.button(',source(name))
        self.assertIn('scroll.setFillViewport(true)',source('BrandUi'))
    def test_headings_guarded(self):
        self.assertIn('if (Build.VERSION.SDK_INT >= 28) v.setAccessibilityHeading(true)',source('BrandUi'))
    def test_touch_target_and_text_wrap(self):
        s=source('BrandUi')
        for marker in ('b.setMinimumHeight(dp(c, BUTTON_MIN_HEIGHT_DP))','b.setMinHeight(dp(c, BUTTON_MIN_HEIGHT_DP))','BUTTON_MIN_HEIGHT_DP = 52','b.setSingleLine(false)','b.setMaxLines(Integer.MAX_VALUE)','b.setTextSize(row ? 20 : 18)','new LinearLayout.LayoutParams(-1, -2)'):
            self.assertIn(marker,s)
        t=source('TestCenterActivity')
        self.assertIn('return BrandUi.button(parent,label,task,0,false)',t)
        self.assertIn('return BrandUi.button(parent,label,task,0,true)',t)
    def test_ui_decision_registry(self):
        with (ROOT/'docs/ui-ux/DECISIONS.tsv').open(encoding='utf-8',newline='') as f:
            rows=list(csv.DictReader(f,delimiter='\t'))
        self.assertEqual(len(rows),300)
        self.assertEqual(collections.Counter(r['atelier'] for r in rows),{'2':40,'3':50,'4':60,'5':70,'6':40,'7':40})
        self.assertEqual(len({r['id'] for r in rows}),300)
        self.assertEqual(collections.Counter(r['statut'] for r in rows),{'VALIDE':259,'VALIDE_MODIFIE':1,'PROPOSE':40})
        self.assertTrue(all(r['statut']=='PROPOSE' for r in rows if r['atelier']=='7'))
        self.assertTrue(all(r['statut'] in ('VALIDE','VALIDE_MODIFIE') for r in rows if r['atelier']!='7'))
        for a,count in ((2,40),(3,50),(4,60),(5,70),(6,40),(7,40)):
            self.assertEqual([r['id'] for r in rows if r['atelier']==str(a)],[f'UX-{a}-{i:02}' for i in range(1,count+1)])
        byid={r['id']:r for r in rows}
        self.assertEqual(byid['UX-2-06']['choix'],'52 dp')
        self.assertEqual(byid['UX-2-07']['choix'],'16 dp')
        self.assertEqual(byid['UX-4-02']['statut'],'VALIDE_MODIFIE')
        for word in ('souriant vert','orange neutre','rouge sans sourire'):
            self.assertIn(word,byid['UX-4-02']['choix'])
        self.assertTrue(all(all(r[k].strip() for k in ('categorie','decision','choix')) for r in rows))
    def test_focus_and_disabled_states(self):
        s=source('BrandUi')
        for marker in ('-android.R.attr.state_enabled','android.R.attr.state_focused','focused.setStroke(dp(c, 3)','new RippleDrawable'):
            self.assertIn(marker,s)

    def test_manual_labels_and_state(self):
        s=source('TestCenterActivity')
        self.assertIn('result.setSaveEnabled(false)',s)
        self.assertIn('Non vérifié automatiquement',s)
        for marker in ('new Spinner(','new EditText(','putIntArray("manual"','PrivacyUi.privateInput(notes)'):
            self.assertNotIn(marker,s)

    def test_disclosure_is_explicit_and_hidden_by_default(self):
        s=source('BrandUi')
        for marker in ('setExpanded(false)','body.setVisibility(value ? View.VISIBLE : View.GONE)','R.string.ui_collapse : R.string.ui_expand','() -> setExpanded(!expanded)'):
            self.assertIn(marker,s)

    def test_master_v1_registry(self):
        with (ROOT/'docs/codex/CONFORMITE-V1.0.tsv').open(encoding='utf-8',newline='') as f:
            entries=list(csv.DictReader(f,delimiter='\t'))
        self.assertEqual([x['id'] for x in entries],[f'Q{i:02}' for i in range(1,95)]+[f'A{i:02}' for i in range(1,19)])
        for entry in entries:
            self.assertTrue(entry['decision_validee'] and entry['preuve_source_21f39_ou_ecart'])
            self.assertIn(entry['statut_21f39'],'PMEV')
            self.assertIn(entry['statut_21f40'],'PMEV')
        self.assertIn('CAHIER-DES-CHARGES-V1.0.md',(ROOT/'AGENTS.md').read_text())
        self.assertIn('CAHIER-DES-CHARGES-V1.0.md',(ROOT/'docs/codex/FEUILLE-DE-ROUTE.md').read_text())

    def test_status_vectors_preserve_official_expression(self):
        ns='{http://schemas.android.com/apk/res/android}'
        svg_ns='{http://www.w3.org/2000/svg}'
        for role,original,ink in (('warning','pause','pepouz_status_warning_ink'),('info','pause','pepouz_status_info_ink'),('error','error','pepouz_error')):
            vector=ET.parse(ROOT/'docs/branding/V2.8/legacy-android-res/drawable'/('pepouz_status_'+role+'.xml')).getroot()
            self.assertEqual(vector.tag,'vector')
            self.assertEqual(vector.get(ns+'viewportWidth'),'128')
            self.assertEqual(vector.get(ns+'viewportHeight'),'128')
            self.assertEqual(vector.get(ns+'width'),'64dp')
            self.assertEqual(vector.get(ns+'height'),'64dp')
            paths=vector.findall('path')
            official=ET.parse(ROOT/'docs/branding/06-illustrations'/('mascotte-'+original+'.svg')).getroot().findall(svg_ns+'path')
            self.assertEqual(len(paths),len(official)+1)
            self.assertEqual(paths[0].get(ns+'fillColor'),'@color/pepouz_status_'+role+'_fill')
            for actual,ref in zip(paths[1:],official):
                for v,s in (('pathData','d'),('strokeWidth','stroke-width'),('strokeLineCap','stroke-linecap'),('strokeLineJoin','stroke-linejoin')):
                    self.assertEqual(actual.get(ns+v),ref.get(s))
                self.assertEqual(actual.get(ns+'strokeColor'),'@color/'+ink)
                self.assertEqual(actual.get(ns+'fillColor'),'#00000000')
    def test_legacy_brand_resources_archived_not_packaged(self):
        import hashlib, json
        archive=ROOT/'docs/branding/V2.8/legacy-android-res'
        manifest=json.loads((archive/'SHA256.json').read_text())
        self.assertEqual(len(manifest),13)
        self.assertEqual(sum(Path(rel).parent.name.startswith("drawable") for rel in manifest),11)
        names={Path(rel).stem for rel in manifest}
        for rel,digest in manifest.items():
            self.assertEqual(hashlib.sha256((archive/rel).read_bytes()).hexdigest(),digest)
        for p in RES.rglob('*'):
            if p.is_file() and p.parent.name.startswith('drawable'):
                self.assertNotIn(p.stem,names)
        for p in (ROOT/'app/src/main').rglob('*'):
            if p.is_file() and p.suffix in ('.java','.xml'):
                for name in names:
                    self.assertNotRegex(p.read_text(),r'(?:@drawable/|R\.drawable\.)'+name+r'\b')
    def test_active_brand_spec_has_no_superseded_asset_directive(self):
        spec=(ROOT/'docs/ui-ux/SPECIFICATION.md').read_text()
        self.assertIn('Branding V2.8',spec)
        self.assertIn('pepouz_active.xml',spec)
        self.assertNotIn('Réutiliser `pepouz_happy.png`',spec)
        self.assertNotIn('Gris neutre à l’arrêt volontaire : recommandation distincte à confirmer',spec)

    def test_notification_prompt_not_on_launch(self):
        s=source('MainActivity');create=s.split('void onCreate(Bundle b)',1)[1].split('void onSaveInstanceState',1)[0]
        self.assertNotIn('requestPermissions(',create)
        self.assertNotIn('maybeAskNotifications()',create)
        self.assertIn('maybeAskNotifications();',s.split('private void startVpn()',1)[1].split('private void maybeAskNotifications()',1)[0])
        self.assertIn('!prefs.getBoolean("notifications_prompted",false)',s)
        self.assertLess(s.index('putBoolean("notifications_prompted",true)'),s.index('requestPermissions('))
    def test_advanced_tests_and_export(self):
        s=source('TestCenterActivity')
        create=s.split('void onCreate(Bundle state)',1)[1].split('private ArrayAdapter',1)[0]
        self.assertEqual(create.count('=primary(l,'),1)
        self.assertEqual(create.count('=button(l,'),1)
        self.assertIn('run=primary(l,getString(R.string.ui_run_tests),this::start)',create)
        self.assertIn('save=button(l,getString(R.string.ui_export_test_report),this::chooseSimpleExport)',create)
        for marker in ('new BrandUi.Section','new Spinner(','new CheckBox(','new EditText(','this::chooseExport'):
            self.assertNotIn(marker,create)
        for marker in ('SelfTest.network(r,Net::resolve,SystemClock::elapsedRealtime,consent)','CyberSelfTest.run(getCacheDir().toPath())','r.merge(cyber)','UnifiedAudit.complete(completed)'):
            self.assertIn(marker,s)

    def test_system_font_and_button_outline(self):
        s=source('BrandUi')
        for marker in ('c.getResources().getFont(R.font.gabarito)','b.setLetterSpacing(0f)','if (destructive) normal.setStroke(dp(c, 1), c.getColor(R.color.pepouz_error))','b.setCompoundDrawableTintList(b.getTextColors())'):
            self.assertIn(marker,s)
        # Only the approved open-licence family, byte for byte, with its licence.
        import hashlib
        pins={'gabarito_400.ttf': '1a6e4b5d7c1931d6f8c830176609580cc272c30ae6b575bc3014c12779cd2d4d', 'gabarito_700.ttf': 'b243d42d60ac7279160cff0ed7fe5771946d2851fc8e95a9af1c15aaa9d8e2cb'}
        self.assertEqual({p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in RES.rglob('*.ttf')},pins)
        self.assertIn('SIL OPEN FONT LICENSE Version 1.1',(RES/'raw/gabarito_ofl.txt').read_text())
        self.assertIn('R.raw.gabarito_ofl',source('MainActivity'))
        self.assertFalse(any(RES.rglob('*.otf')))

    def test_destructive_report_actions_confirmed(self):
        s=source('TestCenterActivity')
        self.assertNotIn('this::confirmClearEndurance',s)
        for marker in ('if(endurance().hasReport())','R.string.ui_replace_report_detail','R.string.ui_clear_report_detail','setPositiveButton("Effacer",(d,w)->{if(endurance().isBusy())'):
            self.assertIn(marker,s)
    def test_scroll_state_has_stable_id(self):
        self.assertIn('scroll.setId(R.id.ui_scroll)',source('BrandUi'))
        self.assertIsNotNone(ET.parse(RES/'values/ids.xml').getroot().find("item[@type='id'][@name='ui_scroll']"))

    def test_spinner_choices_wrap_and_keep_native_semantics(self):
        s=source('TestCenterActivity')
        create=s.split('void onCreate(Bundle state)',1)[1].split('private ArrayAdapter',1)[0]
        self.assertNotIn('new Spinner(',create)
        self.assertNotIn('choiceAdapter()',create)
        self.assertIn('Non vérifié automatiquement',s)

    def test_report_preparation_off_main_thread(self):
        s=source('TestCenterActivity')
        prepare=s.split('private void prepareReport(',1)[1].split('private void deliverReport(',1)[0]
        capture,worker=prepare.split('new Thread(',1)
        for marker in ('probe().report()', 'getApplicationContext()'):
            self.assertIn(marker,capture)
            self.assertNotIn(marker,worker)
        self.assertIn('String text=report(app,',worker)
        self.assertLess(worker.index('String text=report(app,'),worker.index('runOnUiThread('))
        self.assertLess(worker.index('AuditExport.prepare(action,text,structured)'),worker.index('runOnUiThread('))
        report=s.split('private static String report(',1)[1].split('void onActivityResult',1)[0]
        for marker in ('memorySnapshot()', 'memoryDetails(memory)', 'memory.getMemoryStat("summary.total-pss")', 'enduranceProbe().report()', 'connectivity(app)', 'battery(app)'):
            self.assertIn(marker,report)
        for marker in ('notes.getText()', 'manual[i]', 'probe().report()'):
            self.assertNotIn(marker,report)

    def test_report_preparation_lifecycle_and_concurrency(self):
        s=source('TestCenterActivity')
        prepare=s.split('private void prepareReport(',1)[1].split('private void deliverReport(',1)[0]
        for marker in ('!resumed||running||preparingReport||pendingExport!=null', 'REPORT_PREPARATION.compareAndSet(false,true)', 'finally{REPORT_PREPARATION.set(false);}', 'isFinishing()||isDestroyed()', '!resumed||token!=reportGeneration', 'if(output==null)', 'updateReportButtons()'):
            self.assertIn(marker,prepare)
        self.assertLess(prepare.index('!resumed||token!=reportGeneration'),prepare.index('deliverReport(action,output)'))
        self.assertIn('onPause(){resumed=false;reportGeneration++;',s)
        self.assertIn('if(running||preparingReport)return;',s)
        self.assertIn('this::chooseSimpleExport',s)
        chooser=s.split('private void chooseSimpleExport()',1)[1].split('private void chooseExport()',1)[0]
        for marker in ('if(operationBlocked())return;', 'Partager le texte', 'Copier le texte', 'Enregistrer un TXT', 'Enregistrer un ZIP', 'prepareReport(new int[]{1,0,2,5}[i])'):
            self.assertIn(marker,chooser)
        self.assertIn('commitExport(action,output)',s)
        self.assertIn('openInputStream(destination)',s)
        self.assertNotIn('this::chooseExport',s)

    def test_pending_export_button_state(self):
        s=source('TestCenterActivity')
        state=s.split('private void updateReportButtons()',1)[1].split('}',1)[0]
        self.assertIn('pendingExport==null',state)
        create=s.split('void onCreate(Bundle state)',1)[1].split('private ArrayAdapter',1)[0]
        self.assertLess(create.index('pendingExport=draft.pending'),create.index('updateReportButtons()'))
        deliver=s.split('private void deliverReport(',1)[1].split('private static String report(',1)[0]
        self.assertIn('pendingExport=output.bytes;updateReportButtons();',deliver)
        self.assertIn('pendingExport=null;updateReportButtons();',deliver)
        result=s.split('void onActivityResult(',1)[1].split('void onResume()',1)[0]
        self.assertIn('pendingExport=null;updateReportButtons();',result)
        self.assertLess(result.index('updateReportButtons()'),result.index('if(code!=RESULT_OK)return'))

    def test_export_preview_and_binary_contract(self):
        s=source('TestCenterActivity')
        preview=s.split('private void deliverReport(',1)[1].split('private void commitExport(',1)[0]
        self.assertIn('setPositiveButton(',preview)
        self.assertIn('commitExport(action,output)',preview)
        self.assertNotIn('ACTION_CREATE_DOCUMENT',preview)
        for marker in ('completedReport=draft.completed','cancelled?null:r','REPORT_IO.exportBytes(value,','setType(output.mime)','if(previewDialog!=null)previewDialog.dismiss()'):
            self.assertIn(marker,s)

    def test_audit_rotation_retains_measurement_context(self):
        s=source('TestCenterActivity')
        retain=s.split('Object onRetainNonConfigurationInstance()',1)[1].split('private int dp',1)[0]
        for marker in ('startStats,startSnapshot,startAt,startBattery','completedOrInterrupted()'):
            self.assertIn(marker,retain)
        create=s.split('void onCreate(Bundle state)',1)[1].split('private ArrayAdapter',1)[0]
        for marker in ('startStats=draft.stats','startSnapshot=draft.snapshot','startAt=draft.at','startBattery=draft.battery','else {captureBaseline();'):
            self.assertIn(marker,create)
        self.assertEqual(create.count('captureBaseline()'),1)

    def test_audit_process_death_requires_new_consent(self):
        s=source('TestCenterActivity')
        create=s.split('void onCreate(Bundle state)',1)[1].split('private ArrayAdapter',1)[0]
        self.assertIn('getLastNonConfigurationInstance()',create)
        self.assertIn('R.string.ui_audit_restore_lost',create)
        self.assertIn("Relancez les tests", ET.parse(RES/'values/strings.xml').getroot().find("string[@name='ui_audit_restore_lost']").text)
        self.assertNotIn('putString(',s)
        self.assertNotIn('putByteArray(',s)
        self.assertIn('boolean consent=true;',s)
        self.assertIn('text(l,getString(R.string.ui_tests_intro),16)',create)
        intro=ET.parse(RES/'values/strings.xml').getroot().find("string[@name='ui_tests_intro']").text
        for fragment in ('example.com','En lançant les tests, vous autorisez','Cloudflare, Google et CleanBrowsing','hors du tunnel VPN','Aucun rapport n’est envoyé automatiquement'):
            self.assertIn(fragment,intro)
        self.assertNotIn('SelfTest.network(',create)
        self.assertIn('this::start',create)

    def test_audit_operations_guard_shared_workers(self):
        s=source('TestCenterActivity')
        guard=s.split('private boolean operationBlocked()',1)[1].split('private void confirmStartEndurance',1)[0]
        for marker in ('CAMPAIGN.busy()','REPORT_PREPARATION.get()','pendingExport!=null','REPORT_IO.busy()'):
            self.assertIn(marker,guard)
        for method in ('private void start()','private void confirmStartEndurance(int minutes)','private void startEndurance(int minutes)','private void prepareReport(int action)'):
            self.assertIn('if(operationBlocked())return;',s.split(method,1)[1].split('private ',1)[0])
        clear=s.split('private void confirmClearEndurance()',1)[1].split('private void startEndurance',1)[0]
        self.assertEqual(clear.count('if(operationBlocked())return;'),2)
        self.assertIn('if(running||preparingReport)return;if(operationBlocked())return;',s)

    def test_audit_report_deltas_checked(self):
        s=source('TestCenterActivity')
        self.assertIn('if(same)b.append(" delta_total=").append(AuditCampaign.delta(startSnapshot.rows[i][0],x[0]))',s)
        self.assertIn('AuditCampaign.delta(startSnapshot.rows[i][1],x[1])',s)

    def test_portable_import_lifecycle(self):
        s=source('TestCenterActivity')
        choose=s.split('private void chooseImport()',1)[1].split('private void receiveImport',1)[0]
        receive=s.split('private void receiveImport(',1)[1].split('private void chooseExport',1)[0]
        for marker in ('operationBlocked()', 'current==null', 'pendingImport=true', 'Intent.ACTION_OPEN_DOCUMENT', 'Intent.CATEGORY_OPENABLE'):
            self.assertIn(marker,choose)
        for marker in ('pendingImport=false', '!expected||current==null', '"content".equals(source.getScheme())', 'REPORT_PREPARATION.compareAndSet(false,true)', 'new Thread', 'try(InputStream input=', 'finally{REPORT_PREPARATION.set(false);}', '!resumed||token!=reportGeneration||current!=local', 'deliverReport(7,output)'):
            self.assertIn(marker,receive)
        self.assertNotIn('takePersistableUriPermission',receive)
        self.assertLess(receive.index('new Thread'),receive.index('openInputStream'))
        self.assertLess(receive.index('!resumed||token!=reportGeneration||current!=local'),receive.index('deliverReport(7,output)'))

    def test_import_interrupt_keeps_guard_until_worker_finishes(self):
        s=source('TestCenterActivity')
        pause=s.split('protected void onPause()',1)[1].split('protected void onDestroy()',1)[0]
        destroy=s.split('protected void onDestroy()',1)[1]
        self.assertIn('if(importWorker!=null)importWorker.interrupt()',pause)
        self.assertIn('if(importWorker!=null)importWorker.interrupt()',destroy)
        self.assertNotIn('REPORT_PREPARATION.set(false)',pause+destroy)
        self.assertIn('fichier éventuellement incomplet',s)

    def test_motion_is_finite_and_respects_system(self):
        s=source('UiMotion')
        for marker in ('STATUS_MS=240L, PAGE_MS=220L, FELT_MS=460L, GROUND_MS=320L','ValueAnimator.areAnimatorsEnabled()', '!power.isPowerSaveMode()', 'view.isShown()', 'view.isAttachedToWindow()', 'view.animate().cancel()', 'view.setAlpha(1f);view.setTranslationY(0f)', 'setDuration(PAGE_MS)'):
            self.assertIn(marker,s)
        for marker in ('Handler','postDelayed','setRepeatCount','withEndAction','setListener'):
            self.assertNotIn(marker,s)

    def test_memory_measurement_contract(self):
        for name in ('MainActivity','TestCenterActivity','MemoryProbe','EnduranceProbe'):
            code=source(name)
            self.assertNotIn('Debug.getPss()',code,name)
            self.assertIn('summary.total-pss',code,name)
            self.assertIn('Debug.getMemoryInfo(',code,name)
        center=source('TestCenterActivity')
        self.assertIn('Debug.MemoryInfo memory=memorySnapshot();',center)
        self.assertIn('append(memory.getMemoryStat("summary.total-pss")).append("\\n").append(memoryDetails(memory))',center)
        self.assertIn('private static String memoryDetails(Debug.MemoryInfo m)',center)

    def test_report_preparation_cancellation_and_campaign_delivery_order(self):
        s=source('TestCenterActivity')
        prepare=s.split('private void prepareReport(int action)',1)[1].split('private void deliverReport',1)[0]
        self.assertIn('preparationWorker=new Thread',prepare)
        self.assertEqual(prepare.count('RuleParser.checkInterrupted();'),2)
        self.assertIn('catch(IOException|RuntimeException ignored){value=null;}finally{REPORT_PREPARATION.set(false);}',prepare)
        self.assertLess(prepare.index('preparationWorker=null;preparingReport=false;'),prepare.index('if(!resumed||token!=reportGeneration)return;'))
        for method in ('protected void onPause()', 'protected void onDestroy()'):
            self.assertIn('if(preparationWorker!=null)preparationWorker.interrupt()',s.split(method,1)[1].split('}',1)[0])
        campaign=s.split('private void start()',1)[1].split('private void finishCampaign',1)[0]
        self.assertLess(campaign.index('finally{CAMPAIGN.release();}'),campaign.index('finishCampaign(output,status,completed);'))
        self.assertIn('dialog.setOnDismissListener(d->{if(previewDialog==dialog)previewDialog=null;})',s)

    # ---- Approved version 2 of the Visage interface (owner decision, 22 December 2026)
    def strings(self):
        # Non-breaking spaces only decide where a line may end; the approved words stay identical.
        return {x.get('name'):(x.text or '').replace('\u00a0',' ') for x in ET.parse(RES/'values/strings.xml').getroot().findall('string')}
    def body(self,name,signature,source_name='MainActivity'):
        """One Java method, matched by braces."""
        s=source(source_name);start=s.index(signature);i=s.index('{',start);depth=0
        for j in range(i,len(s)):
            depth+=(s[j]=='{')-(s[j]=='}')
            if depth==0:return s[start:j+1]
    def main(self,signature):return self.body('',signature)

    def test_official_identity_and_contact(self):
        t=self.strings();m=source('MainActivity')
        self.assertEqual(t['about_developer'],'© 2026 Le Dépanneur Numérique. Tous droits réservés. Utilisation commerciale interdite.')
        self.assertIn('SUPPORT_EMAIL="pepouz.app@gmail.com"',m);self.assertNotIn('contact@',m)
        self.assertIn('licences respectives',t['about_rights_scope']);self.assertIn('R.string.about_rights_scope',m)
        self.assertEqual(t['app_name'],"Pépouz’");self.assertEqual(t['brand_slogan'],'Naviguez l’esprit tranquille.')

    def test_validated_wording(self):
        t=self.strings()
        for key,value in {'ui_filters_active':'Pépouz’ vous protège','ui_protection_normal':'Tout fonctionne.','ui_filters_partial':'Protection limitée',
                'ui_partial_threats':'Les menaces ne sont plus bloquées.','ui_weak_threats':'Les menaces sont moins bien bloquées pour le moment.','layer_weak_threats':'Moins bien bloquées','ui_partial_ads':'Les publicités ne sont plus bloquées.','error_title':'Protection indisponible',
                'ui_pause_active':'Pépouz’ est en pause','ui_resume_now':'Reprendre','enable_protection':'Activer','pause_protection':'Mettre en pause',
                'welcome_title':'Bonjour, moi c’est Pépouz’','tip_free':'Pépouz’ est gratuit et le restera.','support_title':'Aide et contact'}.items():
            self.assertEqual(t[key],value,key)

    def test_limits_are_stated_plainly(self):
        t=self.strings()
        self.assertIn('ne vous rend pas anonyme',t['ui_protection_permission_detail']);self.assertIn('ne bloque pas toutes les publicités',t['ui_protection_permission_detail'])
        self.assertIn('Un seul VPN',t['ui_protection_permission_detail'])
        page=self.main('private void buildLimits(')
        for key in ('limit_ads','limit_antivirus','limit_anonymous','limit_bypass','limit_vpn'):self.assertIn('R.string.'+key,page);self.assertTrue(t[key])
        self.assertIn('ne remplace pas un antivirus',t['ui_protection_device_help'])
        for provider in ('Cloudflare','CleanBrowsing','Google','voit le nom du site'):self.assertIn(provider,t['data_services'])
        self.assertIn('R.string.data_services',self.main('private void buildData('));self.assertIn('chiffrée',t['how_4_text'])

    def test_positive_state_needs_both_observed_layers(self):
        r=self.main('private void render()')
        self.assertEqual(source('MainActivity').count('R.string.ui_filters_active'),1)
        self.assertIn('case BOTH:title=getText(R.string.ui_filters_active)',r)
        self.assertIn('HomeUiState.securityCoverage(localSecurity,H4Admission.APPROVED_ROUTE,remoteSecurity)',r)
        self.assertIn('state.coverage(settled,actualSecurity.loaded,actualSecurity.advertisingActive(),securityCovered,weakened)',r)
        self.assertIn('choiceView.stable&&!choiceView.securityMismatch()&&!choiceView.advertisingMismatch()',r)
        self.assertIn('DnsVpn.excludedAppsApplied?R.string.brand_active_detail',r)
        self.assertIn('return approvedRoute?observedProtectiveRoute:local;',source('HomeUiState'))
        self.assertIn('H4Admission.APPROVED_ROUTE,protectiveRouteConfigured()',source('DnsVpn'))
        self.assertIn('!requested?R.string.layer_off:!running?R.string.layer_paused:!loaded||!settled?R.string.layer_wait:covered?R.string.layer_on:R.string.layer_unavailable',source('MainActivity'))

    def test_limited_state_names_the_missing_layer(self):
        self.assertIn('actualSecurity.advertisingActive()?R.string.ui_partial_threats:R.string.ui_partial_ads',self.main('private void render()'))
        self.assertIn('view.actual.advertisingActive()?R.string.ui_partial_threats:R.string.ui_partial_ads',source('DnsVpn'))
        # The backup service recognises far fewer threats: home page, settings, notification and tile must all say so.
        self.assertIn('case WEAKENED:title=getText(R.string.ui_filters_partial);description=getText(R.string.ui_weak_threats)',self.main('private void render()'))
        self.assertIn('weakened?R.string.layer_weak_threats:R.string.layer_on_threats',source('MainActivity'))
        self.assertIn('case WEAKENED: message=R.string.ui_weak_threats',source('DnsVpn'))
        self.assertIn('return message==R.string.ui_weak_threats||',source('DnsVpn'))

    def test_pause_is_one_gesture_and_bounded(self):
        choose=self.main('private void choosePause()');pause=self.main('private void pauseFor(int minutes)')
        self.assertIn('minutes={5,15,30,60}',choose);self.assertIn('?R.string.pause_this_morning:R.string.pause_morning',choose);self.assertIn('R.string.cancel',choose)
        self.assertNotIn('AutoStart.',choose)
        self.assertLess(pause.index('DnsVpn.lockdownNow()'),pause.index('AutoStart.pause(this,minutes)'))
        self.assertLess(pause.index('protectionActionAvailable()'),pause.index('AutoStart.pause(this,minutes)'))
        self.assertIn('AutoStart.finishPause(this)',pause);self.assertNotIn('ask(',pause)
        self.assertIn('ms>=MORNING_MIN&&ms<=MORNING_MAX',source('AutoStart'));self.assertIn('MORNING_MAX=28*3_600_000L',source('AutoStart'))

    def test_reinforced_blocking_is_explained_and_off_by_default(self):
        s=source('MainActivity');r=source('Rules')
        choose=s.split('private void chooseReinforced(',1)[1].split('private void requestReinforced(',1)[0]
        self.assertIn('settingsReinforced.setChecked(false);',choose)
        self.assertIn('ask(R.string.reinforced_ask,getText(R.string.reinforced_detail)',choose)
        self.assertIn('protectionFile(c,REINFORCED_CHOICE).read("false","false")',r)
        self.assertIn('on=advertising&&Rules.reinforcedRequested(this)',s)

    def test_late_keyboard_word_on_a_closed_page_is_ignored(self):
        s=source('MainActivity')
        self.assertIn('int count){if(siteError!=null)action.run();}',s)
        self.assertIn('siteRows=null;siteError=null;}',s)

    def test_vpn_consent_and_durable_stop_are_confirmed(self):
        toggle=self.main('private void toggleVpn()')
        self.assertLess(toggle.index('ui_protection_permission_detail'),toggle.index('startActivityForResult(current,10)'))
        self.assertIn('if(permission==null){startVpn();return;}',toggle)
        stop=self.main('private void stopDurably()')
        self.assertLess(stop.index('ask(R.string.ui_stop_durable_title'),stop.index('AutoStart.remember(this,false)'))
        self.assertLess(stop.index('DnsVpn.lockdownNow()'),stop.index('AutoStart.remember(this,false)'))

    def test_stale_main_action_never_pauses(self):
        s=self.main('private void primaryAction()')
        self.assertIn('if(displayedAction!=R.string.pause_protection&&(DnsVpn.active||DnsVpn.recovering))',s)
        self.assertIn('if(displayedAction==R.string.pause_protection&&!DnsVpn.active&&!DnsVpn.recovering)',s)
        ready=s.split('TcpHealth.State.READY&&!DnsVpn.dnsOutage){',1)[1].split('}',1)[0]
        self.assertIn('RefreshJob.retryFilters(this)',ready)
        for forbidden in ('toggleVpn(','startForegroundService(','setSecurityRequested(','setAdvertisingRequested('):self.assertNotIn(forbidden,ready)

    def test_sheet_runs_an_action_only_from_its_button(self):
        s=source('Sheet')
        self.assertEqual(s.count('accept.run()'),1);self.assertEqual(s.count('refuse.run()'),1)
        for forbidden in ('setOnDismissListener','setOnCancelListener'):self.assertNotIn(forbidden,s)
        self.assertIn('new ScrollView(a)',s) # enlarged text stays reachable

    def test_home_never_scrolls_and_never_turns(self):
        """Asked by the owner on 2026-12-25: seen on real phones, a page taller than the screen."""
        s=source('MainActivity');b=source('BrandUi');h=source('HomeColumn')
        self.assertIn('new BrandUi.Page(this,tab==MainTab.HOME)',s)
        for guard in ('return !still && super.onInterceptTouchEvent(e)','return !still && super.onTouchEvent(e)','setVerticalScrollBarEnabled(false)','still ? new HomeColumn(c)'):self.assertIn(guard,b)
        # Everything written on Home takes part in the fit; a word added later must join the list.
        home=self.main('private void buildHome(LinearLayout l)')
        self.assertIn('fit(face,homeAdvertisingCount,brand,status,statusDetail,homeCountLabel,exceptionStatus)',home)
        self.assertEqual(home.count('l.addView('),6)
        self.assertIn('HomeFit.of(',h)
        welcome=self.main('private void showWelcome(boolean first)')
        self.assertIn('new BrandUi.Page(this,true)',welcome);self.assertIn('l.fit(smile,null,title,message,free,go,vpn)',welcome)
        m=(ROOT/'app/src/main/AndroidManifest.xml').read_text(encoding='utf-8')
        self.assertEqual(m.count('<activity '),1);self.assertEqual(m.count('android:screenOrientation="portrait"'),1)
        # Refusing to be resized would put black bars around the page when a foldable opens: seen on 2026-12-25.
        self.assertNotIn('resizeableActivity',m);self.assertIn('PROPERTY_COMPAT_ALLOW_ORIENTATION_OVERRIDE" android:value="false"',m)
        for f in (ROOT/'app/src/main/java').rglob('*.java'):self.assertNotIn('setRequestedOrientation',f.read_text(encoding='utf-8'),f.name)

    def test_pages_are_lazy_and_drafts_never_survive(self):
        s=source('MainActivity');create=self.main('public void onCreate(Bundle b)')
        self.assertIn('buildHome(page(MainTab.HOME))',create)
        for builder in ('buildActivity(','buildSettings(','buildSites(','buildApps(','requestPermissions(','maybeAskNotifications('):self.assertNotIn(builder,create)
        self.assertIn('if(previous!=null&&previous!=next&&fresh(previous))drop(previous);',s)
        self.assertEqual(self.main('protected void onSaveInstanceState(Bundle out)').count('putString('),1)
        leave=self.main('private void openTab(MainTab next)')
        for marker in ('appsRequest++','installRequest++','diagnosticRequest++','invalidateSecurityDelivery()'):self.assertIn(marker,leave)

    def test_allowed_sites_editor(self):
        s=source('MainActivity');save=self.main('private void saveSites()')
        self.assertIn('if(selectedTab!=null&&dirty()){',s);self.assertIn('R.string.ui_domain_discard,()->openTab(next),R.string.ui_domain_keep_editing,null',s)
        self.assertLess(save.index('ExceptionInput.validate(raw)'),save.index('storeSites(raw)'))
        self.assertLess(save.index('Rules.isCurrentExceptionEdit(siteRevision)'),save.index('storeSites(raw)'));save=self.main('private Object storeSites(String raw)')
        self.assertIn('applied&&!Rules.exceptionsPending()?R.string.ui_exceptions_saved:R.string.ui_exceptions_pending',save)
        failure=save.split('catch(RuntimeException e){',1)[1];self.assertIn('ui_exceptions_pending',failure);self.assertNotIn('ui_exceptions_saved',failure)
        self.assertEqual(s.count('Rules.saveExceptions('),1)
        # One gesture: adding or removing is saved at once, after the same validation.
        self.assertIn('fillSites();saveSites();',self.main('private void addSite()'));self.assertIn('siteDraft.remove(draftIndex);fillSites();saveSites();',s)
        self.assertIn('PrivacyUi.privateInput(e)',self.main('private EditText field('))
        # The keyboard opens only when the field is touched, never by itself after a sheet.
        self.assertIn('android:windowSoftInputMode="stateAlwaysHidden"',(MAIN/'AndroidManifest.xml').read_text())
        self.assertIn('domain.equals(siteDraft.entries.get(draftIndex))',self.main('private void fillSites()'))
        # Removing from the overview obeys the same guards: the displayed list must still be the saved one.
        listed=self.main('private void listAllowed()')
        self.assertLess(listed.index('!Rules.isCurrentExceptionEdit(revision)'),listed.index('storeSites(draft.raw())'));self.assertIn('!domain.equals(draft.entries.get(at))',listed)
        self.assertIn('ExceptionInput.acceptsEdit',self.main('private void buildLongList('))
        self.assertIn('même ici',self.strings()['ui_domains_threats'])

    def test_new_exclusion_is_confirmed_and_write_is_checked(self):
        confirm=self.main('private void confirmApps()');save=self.main('private void saveApps(')
        self.assertIn('if(added.isEmpty()){saveApps(previous,wanted);return;}',confirm)
        self.assertIn('R.string.ui_apps_confirm_action,()->saveApps(previous,wanted)',confirm)
        self.assertLess(save.index('AppExclusions.save(app,expected,chosen)'),save.index('startForegroundService'))
        self.assertIn('if(persisted&&(DnsVpn.active||DnsVpn.recovering))',save);self.assertIn('!persisted?R.string.ui_apps_write_failed',save)
        load=self.main('private void loadApps()')
        self.assertLess(load.index('new Thread('),load.index('queryIntentActivities'));self.assertIn('request!=appsRequest||selectedTab!=MainTab.APPS&&selectedTab!=MainTab.EXCEPTIONS',load)
        fill=self.main('private void fillApps(');self.assertLess(fill.index('if(choices.selected.contains(choices.packages[i]))order.add(i)'),fill.index('if(!choices.selected.contains(choices.packages[i]))order.add(i)'))

    def test_phone_check_observes_only(self):
        s=source('SecurityDiagnosticActivity')
        for marker in ('if(!PERMISSIONS_SCAN.compareAndSet(false,true))','finally{PERMISSIONS_SCAN.set(false);}','permissionsWorker=null;PERMISSIONS_SCAN.set(false);','request!=permissionsRequest','permissionsWorker.interrupt();permissionsWorker=null;','securityResumed=false;invalidateSecurityDelivery();super.onPause();'):
            self.assertIn(marker,s)
        for forbidden in ('getSharedPreferences','openConnection','FileOutputStream','Log.','removeActiveAdmin(','ACTION_CREATE_DOCUMENT'):self.assertNotIn(forbidden,s)
        self.assertNotIn('SecurityDiagnosticActivity',(MAIN/'AndroidManifest.xml').read_text())

    def test_report_is_read_before_sending_and_holds_no_site(self):
        diagnostic=self.main('private void diagnostic()');report=self.main('private String report(');mail=self.main('private void supportMail(')
        self.assertIn('usable()&&request==diagnosticRequest&&selectedTab==MainTab.HELP',diagnostic)
        self.assertIn('Intent.ACTION_SENDTO',mail);self.assertIn('Uri.encode(body)',mail);self.assertIn('PrivacyUi.copySensitive',mail)
        for forbidden in ('exceptions','AppExclusions','siteDraft','getInstalled','Settings.Secure','Net.','EXTRA_STREAM'):self.assertNotIn(forbidden,diagnostic+report+mail)
        t=self.strings();self.assertIn('jamais les sites que vous visitez',t['report_detail']);self.assertIn('Vous relirez le message',t['report_detail'])

    def test_tip_only_opens_the_owner_site(self):
        s=source('MainActivity')
        self.assertIn('private static final String SITE="https://www.ledepanneurnumerique.fr/pepouz/";',s)
        self.assertNotIn('stripe',s.lower());self.assertNotIn('stripe',(ROOT/'app/build.gradle').read_text().lower())
        self.assertIn('Intent.ACTION_VIEW,Uri.parse(SITE)',self.main('private void openSite()'))
        self.assertIn('ne débloque rien de plus',self.strings()['tip_note'])

    def test_quick_actions_are_private_and_never_prompt(self):
        q=source('QuickAction');r=source('QuickReceiver');t=source('QuickTile');n=source('Notifications')
        for forbidden in ('startActivity(','requestPermissions(','stopService'):self.assertNotIn(forbidden,q+r)
        self.assertLess(q.index('DnsVpn.lockdownNow()'),q.index('AutoStart.pause(c,PAUSE_MINUTES)'))
        self.assertLess(q.index('if(!permitted(c))'),q.index('AutoStart.remember(c,true)'))
        self.assertIn('setAuthenticationRequired(true)',n);self.assertIn('PendingIntent.FLAG_IMMUTABLE',n)
        self.assertIn('if(QuickAction.running()&&isLocked()){unlockAndRun(this::toggle);return;}',t)
        self.assertIn('onStopListening(){main.removeCallbacks(refresh);}',t)

    def test_notifications_show_expression_colour_and_action(self):
        v=source('DnsVpn')
        self.assertIn('setSmallIcon(notificationIcon(message))',v);self.assertIn('setColor(getColor(notificationColor(message)))',v)
        self.assertIn('PauseText.clock(AutoStart.remaining(this)',v)
        self.assertIn('Notifications.action(this,QuickAction.RESUME,R.string.ui_resume_now)',v)
        self.assertIn('else if(active||recovering)builder.addAction(Notifications.action(this,QuickAction.PAUSE,R.string.pause_protection))',v)
        for state in ('active','warning','error','progress','pause','unknown'):self.assertIn('R.drawable.ic_pepouz_notify_'+state,v)

    def test_security_exceptions_are_retired_safely(self):
        v=source('DnsVpn');route=v.split('private int requestedDnsRoute(){',1)[1].split('\n    }',1)[0]
        self.assertNotIn('return 2',route);self.assertNotIn(':2',route);self.assertTrue(route.rstrip().endswith('return 1;'))
        self.assertLess(v.index('Rules.retireSecurityExceptions(this)'),v.index('Rules.load(this)'))
        self.assertNotIn('setSecurityExceptions',source('MainActivity'))

    def test_activity_uses_one_snapshot(self):
        s=self.main('private void renderActivity(');d=source('DayCounts');t=self.strings()
        self.assertEqual(s.count('counter.week()'),1);self.assertIn('counter.storageHealthy()',s);self.assertIn('days[i]<0?getString(R.string.day_unknown)',s)
        self.assertEqual(t['activity_note'],'Publicités et traqueurs bloqués sur votre téléphone.')
        # Seven numbers a week: never a name, an hour or a longer history.
        self.assertIn('DAYS=7',d)
        for forbidden in ('String domain','query','Date','Instant'):self.assertNotIn(forbidden,d)

    def test_owner_wording_is_exact(self):
        t=self.strings();about=self.main('private void buildAbout(');data=self.main('private void buildData(');how=self.main('private void buildHow(')
        for n in range(1,9):self.assertIn(f'R.string.about_{n}',about)
        for n in range(1,7):self.assertIn(f'R.string.data_{n}',data)
        for n in range(1,5):self.assertIn(f'R.string.how_{n}_text',how)
        self.assertIn('Aucune application ne peut le garantir à 100 %.',t['how_limit']);self.assertIn('R.string.how_limit',how)
        self.assertEqual(t['about_1'],'Plus de liberté. Moins de tracas. L’esprit Pépouz’.');self.assertIn('R.string.brand_slogan',about)
        # Beta is a word on screen only: the update rules compare plain version numbers.
        self.assertEqual(t['brand_version'],'Version %1$s bêta');self.assertIn('filters.advertisingManifest.sequence()',about);self.assertNotIn('bêta',(ROOT/'app/build.gradle').read_text())
        self.assertEqual(t['data_1'],'Votre vie privée vous appartient.')
        self.assertNotIn('garde aucune trace',' '.join(t.values()))

    def test_news_once_and_never_on_a_first_installation(self):
        s=source('MainActivity');n=self.main('private void showNews()')
        self.assertIn('newsDue=welcomeSeen()&&',s);self.assertLess(n.index('putInt("news",NEWS)'),n.index('ask('));self.assertIn('putBoolean("welcome_v3_seen",true).putInt("news",NEWS)',s)
        self.assertIn('if(newsDue&&selectedTab==MainTab.HOME&&travel==null)showNews();',s)

    def test_update_stays_fail_closed(self):
        s=self.main('private void installUpdate()')
        order=[s.index(x) for x in ('Updates.verifiedUri(app)','if(request!=installRequest||!installAllowed())return;','if(checkFailed)','if(!ok)','ask(R.string.ui_install_confirm_title','Intent.ACTION_VIEW')]
        self.assertEqual(order,sorted(order));self.assertEqual(source('MainActivity').count('Updates.verifiedUri(app)'),1)
        self.assertIn('ApkProvider.uri(r).equals(u)',source('Updates'));self.assertIn('cm.isActiveNetworkMetered()',source('RefreshJob'))
        for key in ('filter_schedule_status','security_schedule_status','initial_filter_schedule_status','apk_schedule_status'):self.assertIn('"'+key+'"',self.main('private void renderUpdates('))
        self.assertIn('if(!UpdateText.FAILED.equals(outcome))edit.putLong("apk_checked"',source('RefreshJob'))

    def test_motion_is_light_and_stops_with_the_page(self):
        f=source('FaceView');s=source('MainActivity')
        for forbidden in ('setRepeatCount','Handler','postDelayed'):self.assertNotIn(forbidden,f)
        self.assertIn('!UiMotion.allowed(this))return;',f);self.assertIn('REST_MIN_MS=3000L,REST_SPREAD_MS=5000L,LIVELY_MS=60_000L',s)
        self.assertIn('if(selectedTab==MainTab.HOME&&now>=nextMove)',s);self.assertIn('if(now-lastTouch<LIVELY_MS)face.live(',s)
        # Playful only while all is well; asleep only during a pause that ends by itself.
        self.assertIn('look==VisageLook.PAUSED&&share>0f',f);self.assertIn('if(look!=VisageLook.ACTIVE)return;',f)
        self.assertIn('if(state!=HomeUiState.PAUSED)startRequestedUntil=0;',s);self.assertIn('elapsedRealtime()+4000',s)
        bar=source('WeekView')
        # The words of a new state are never written on the ground of the old one.
        self.assertIn('presence((a.getAnimatedFraction()-0.4f)/0.6f)',s);self.assertIn('onAnimationEnd(android.animation.Animator done){presence(1f);}',s)
        self.assertIn('if(!UiMotion.allowed(this))return;',bar);self.assertNotIn('setRepeatCount',bar)
        self.assertIn('if(week!=null)week.stop();',s);self.assertIn('if(resumed&&next==MainTab.ACTIVITY)week.enter();',s)
        self.assertIn('stopMotion();super.onPause()',s);self.assertEqual(s.count('h.postDelayed('),1)

    def test_switches_request_and_status_observes(self):
        s=source('MainActivity')
        self.assertIn('control.setOnClickListener(v->request.accept(control.isChecked()))',s)
        self.assertIn('settingsAds.setEnabled(idle);settingsThreats.setEnabled(idle);',s)
        self.assertIn('idle&&view.advertisingMismatch()?R.string.experimental_security_failed',s);self.assertIn('idle&&view.securityMismatch()?R.string.experimental_security_failed',s)

    def test_accessible_structure(self):
        s=source('MainActivity')
        for marker in ('scroll.setAccessibilityPaneTitle(getText(titleOf(tab)))','b.setSelected(i==selected)','status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE)','remove.setContentDescription(getString(R.string.ui_domain_remove_named,name))','new LinearLayout.LayoutParams(dp(48),dp(48))'):
            self.assertIn(marker,s)
        self.assertIn('BUTTON_MIN_HEIGHT_DP = 52',source('BrandUi'))

    def test_first_opening(self):
        w=self.main('private void showWelcome(boolean first)')
        self.assertIn('if(first&&welcomeSeen())return;',w);self.assertIn('getBoolean("welcome_v3_seen",false)',self.main('private boolean welcomeSeen()'))
        for forbidden in ('VpnService.prepare','deliverChoice','startVpn('):self.assertNotIn(forbidden,w)
        self.assertIn('!DnsVpn.active&&!DnsVpn.recovering){selectTab(MainTab.HOME);toggleVpn();}',w)

    def test_offline_attribution(self):
        n=self.main('private void buildSources(LinearLayout page)');self.assertIn('bytes.size()+n>limit',source('MainActivity'))
        for marker in ('getAssets().open("ADS-ATTRIBUTION.txt"),65536)','about_no_adaway_notice','about_notice_unavailable'):self.assertIn(marker,n)
        self.assertIn('CC BY 3.0',self.strings()['about_adaway_source']);self.assertIn('ne remplace pas les notices complètes',self.strings()['about_components'])

    def test_development_center_is_not_a_release_entry_point(self):
        s=source('MainActivity')
        self.assertIn('if(BuildConfig.DEBUG)row(page,R.string.ui_test_center,this::openTests);',s)
        self.assertIn('private void openTests(){\n        if(!BuildConfig.DEBUG)return;',s)

    def test_travelling_face_is_finite_and_always_settles(self):
        t=source('FaceTravel');s=source('MainActivity');m=source('UiMotion')
        for forbidden in ('setRepeatCount','Handler','postDelayed','setOnTouchListener','static FaceTravel'):self.assertNotIn(forbidden,t)
        self.assertIn('TRAVEL_MS=360L, OPEN_MS=480L, HANDOVER_MS=250L',m) # never longer than half a second
        done=self.body('','void finish()','FaceTravel')
        for marker in ('if(last==null)return;','last.cancel();begin();','parent.removeView(this)','once.run()'):self.assertIn(marker,done)
        self.assertIn('endTravel();',self.main('private void stopMotion()'));self.assertIn('endTravel();',self.main('private void openTab(MainTab next)'))
        self.assertIn('if(covered!=null)covered.setVisibility(View.GONE);',self.main('private void beginTravel(FaceTravel moving,boolean home,MainTab left)'))
        # Android's launch screen is released on every path, including a refusal.
        opening=self.main('private void openFromIcon()');self.assertRegex(opening,r'else opening\.release\(\);\n\s+splash\.remove\(\);')
        # Never waits for a hand-over that does not come.
        self.assertIn('opening.hold();beginOpening(opening,()->opening.postDelayed(opening::release,UiMotion.HANDOVER_MS));',opening)
        self.assertIn('welcomeSeen()&&UiMotion.possible(this)',self.main('public void onCreate(Bundle b)'))

    def test_motion_can_be_switched_off(self):
        m=source('UiMotion');s=source('MainActivity')
        self.assertIn('possible(Context context){return wanted(context)&&systemAllows(context);}',m)
        for name in ('FaceView','FaceTravel','WeekView'):self.assertIn('UiMotion.allowed(this)',source(name),name)
        self.assertIn('if(!on)stopMotion();',s);self.assertIn('!motion?R.string.motion_off:UiMotion.systemAllows(this)?R.string.motion_on:R.string.motion_system',s)
        self.assertIn('if(allowed(view))view.performHapticFeedback(',m);self.assertNotIn('VIBRATE',(MAIN/'AndroidManifest.xml').read_text())
        # Removed at the owner's request: the eyes never follow a touch.
        for gone in ('glance','gaze','dispatchTouchEvent'):self.assertNotIn(gone,(s+source('FaceView')).lower() if gone.islower() else s)
        # The time left in a pause is information: it does not depend on motion.
        self.assertIn('face.show(look,false,pauseShare)',s)

    def test_no_retired_function_left(self):
        s=''.join(p.read_text() for p in JAVA.glob('*.java'))
        for gone in ('AppearancePreferences','cyberSelfTest(','openSecurityExceptions','UI_MODE_NIGHT','LinkCheck','securityOpinion','ACTION_SEND.equals'):self.assertNotIn(gone,s)
        workflow=(ROOT/'.github/workflows/android.yml').read_text()
        self.assertIn('python3 scripts/test-ui-policy.py',workflow);self.assertIn('if: ${{ false }}',workflow)

if __name__ == '__main__': unittest.main(verbosity=2)
