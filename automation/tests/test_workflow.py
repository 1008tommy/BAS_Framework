"""Offline regression tests; fixtures are synthetic and do not contact any server."""
import copy
import gzip
import json
import tempfile
import unittest
from pathlib import Path
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
import reporting.build_dashboard as build_dashboard
import collection.remote_collect as remote_collect
from collection.match_results import correlate

START = '2020-01-02T00:00:00+00:00'
END = '2020-01-02T00:05:00+00:00'

def report():
    return {'name':'test', 'finish':END, 'host_group':[{'paw':'a','host':'Test','host_ip_addrs':['10.0.0.1']}],
            'steps':{'a':{'steps':[{'link_id':'one','name':'discovery','command':'tasklist /m','pid':100,
             'status':0,'delegated':START,'run':'2020-01-02T00:01:00Z'}]}}}

def event():
    return {'id':'record-1','timestamp':'2020-01-02T00:01:00Z','agent':{'id':'002','name':'Test','ip':'10.0.0.1'},
            'data':{'win':{'system':{'eventID':'1','providerName':'Microsoft-Windows-Sysmon','systemTime':'2020-01-02T00:00:59Z','computer':'Test'},
             'eventdata':{'processId':'100','parentProcessId':'50','commandLine':'powershell.exe -C tasklist /m'}}},
            'rule':{'id':'0','description':'An archive rule is not an alert'}}

def export(records, archive=False, status='success'):
    return {'collection_status':status,'agent_id':'002','start':START,'end':END,
            ('event_count' if archive else 'alert_count'):len(records), ('events' if archive else 'alerts'):records}

def scheduled_report():
    rep=report()
    rep['steps']['a']['steps']=[
        {'link_id':'create','name':'create task','command':r'schtasks.exe /Create /TN "Lab" /TR "C:\Windows\System32\cmd.exe /c mkdir C:\BASLab\done" /SC ONLOGON',
         'pid':100,'status':0,'delegated':START,'run':'2020-01-02T00:01:00Z'},
        {'link_id':'run','name':'run task','command':'schtasks.exe /Run /TN "Lab"',
         'pid':200,'status':0,'delegated':'2020-01-02T00:01:05Z','run':'2020-01-02T00:01:15Z'}]
    return rep

def scheduled_action_event():
    e=event()
    e['timestamp']='2020-01-02T00:01:11Z'
    e['data']['win']['system']['systemTime']='2020-01-02T00:01:10Z'
    e['data']['win']['eventdata']={
        'processId':'300','parentProcessId':'400',
        'image':r'C:\Windows\System32\cmd.exe',
        'commandLine':r'"C:\Windows\System32\cmd.exe" /c mkdir C:\BASLab\done',
        'parentImage':r'C:\Windows\System32\svchost.exe',
        'parentCommandLine':r'C:\Windows\System32\svchost.exe -k netsvcs -p -s Schedule'}
    e['rule']={'id':'92052','description':'Generic command prompt alert'}
    return e

def download_report():
    rep=report()
    rep['steps']['a']['steps'][0].update(
        name='download lab script',
        command=r"Invoke-WebRequest -Uri 'http://lab/file/download' -OutFile $path",
        attack={'technique_id':'T1105'},
        output={'stdout':r'C:\BASLab\delivery-test\lab-note.ps1'})
    return rep

def file_creation_event():
    e=event()
    e['data']['win']['system']['eventID']='11'
    e['data']['win']['eventdata']={
        'processId':'100','processGuid':'{test-guid}',
        'image':r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe',
        'targetFilename':r'C:\BASLab\delivery-test\lab-note.ps1'}
    e['rule']={'id':'92203','description':'Executable file created by powershell'}
    return e

def renamed_utility_report():
    rep=report()
    rep['steps']['a']['steps'][0].update(
        name='stage renamed lab utility',
        command=(r"$dir='C:\BASLab\masquerade-test'; $dst=Join-Path $dir 'lab-helper.exe'; "
                 r"Copy-Item -LiteralPath 'C:\Windows\System32\whoami.exe' -Destination $dst; "
                 r"Get-Item -LiteralPath $dst | Select-Object FullName,Length"),
        attack={'technique_id':'T1036.003'},
        output={'stdout':'FullName Length\n-------- ------\n'
                         'C:\\BASLab\\masquerade-test\\lab-helper.exe 98304'})
    return rep

def renamed_utility_file_event():
    e=file_creation_event()
    e['data']['win']['eventdata']['targetFilename']=r'C:\BASLab\masquerade-test\lab-helper.exe'
    return e

def scriptblock_event(text='tasklist /m', pid='100', mitre=None, rule_id='91815', level=4):
    e=event()
    e['data']['win']['system']['eventID']='4104'
    e['data']['win']['system']['providerName']='Microsoft-Windows-PowerShell'
    e['data']['win']['system']['processID']=pid
    e['data']['win']['eventdata']={'scriptBlockText':text}
    rule={'id':rule_id,'description':'PowerShell script block executed','level':level}
    if mitre is not None:
        rule['mitre']={'id':mitre if isinstance(mitre,list) else [mitre]}
    e['rule']=rule
    return e

def tagged_report(technique='T1057'):
    rep=report()
    rep['steps']['a']['steps'][0]['attack']={'technique_id':technique}
    return rep

class RegressionTests(unittest.TestCase):
    def result(self, alerts=None, archives=None, rep=None):
        return correlate(rep or report(), export(alerts or []), '002', archives=archives)['results'][0]

    def test_archive_confirms_collection_not_detection(self):
        row=self.result(archives=export([event()],True))
        self.assertEqual(row['event_collection'],'confirmed')
        self.assertEqual(row['detection'],'no_matching_alert_observed')
        self.assertEqual(row['matched_archive_event_count'],1)
        self.assertEqual(row['rule_ids'],'')
        self.assertNotIn('rule_id',row['archive_evidence'][0])

    def test_alert_confirms_even_when_archives_unavailable(self):
        row=self.result([event()],export([],True,'unavailable'))
        self.assertEqual(row['detection'],'observed')
        self.assertEqual(row['collection_evidence_sources'],'alerts')
        self.assertEqual(row['event_collection'],'confirmed')

    def test_empty_error_missing_sources_do_not_claim_missed(self):
        for archive in (None,export([],True),export([],True,'error'),export([],True,'unavailable')):
            row=self.result(archives=archive)
            self.assertEqual(row['event_collection'],'not_confirmed')
            self.assertEqual(row['detection'],'no_matching_alert_observed')

    def test_ambiguous_archive_does_not_confirm(self):
        rep=report(); rep['steps']['a']['steps'].append(copy.deepcopy(rep['steps']['a']['steps'][0]))
        row=self.result(archives=export([event()],True),rep=rep)
        self.assertEqual(row['event_collection'],'ambiguous_review')
        self.assertEqual(row['matched_archive_event_count'],0)

    def test_agent_and_window_mismatch_rejected(self):
        for key,value in [('agent_id','001'),('end','2020-01-02T00:06:00Z')]:
            archive=export([event()],True); archive[key]=value
            with self.assertRaises(ValueError): self.result(archives=archive)

    def test_child_matches_but_grandchild_does_not(self):
        e=event(); e['data']['win']['eventdata'].update(processId='200',parentProcessId='100',commandLine='tasklist.exe /m',parentCommandLine='powershell -C tasklist /m')
        self.assertEqual(self.result(archives=export([e],True))['matched_archive_event_count'],1)
        e['data']['win']['eventdata']['parentProcessId']='200'
        self.assertEqual(self.result(archives=export([e],True))['matched_archive_event_count'],0)

    def test_wrong_host_time_and_pid_do_not_match(self):
        for category in ('host','time','pid'):
            e=event()
            if category=='host': e['data']['win']['system']['computer']='Other'
            if category=='time': e['data']['win']['system']['systemTime']='2020-01-01T20:00:00Z'
            if category=='pid': e['data']['win']['eventdata']['processId']='999'
            self.assertEqual(self.result(archives=export([e],True))['event_collection'],'not_confirmed')

    def test_custom_agent_name_uses_windows_computer_and_legacy_fallback(self):
        e=event(); e['agent']['name']='CustomEnrollmentName'
        self.assertEqual(self.result(archives=export([e],True))['matched_archive_event_count'],1)
        del e['data']['win']['system']['computer']
        self.assertEqual(self.result(archives=export([e],True))['matched_archive_event_count'],0)
        e['agent']['name']='Test'
        self.assertEqual(self.result(archives=export([e],True))['matched_archive_event_count'],1)

    def test_short_caldera_host_matches_windows_fqdn_but_not_another_domain(self):
        e=event(); e['data']['win']['system']['computer']='TEST.apt29.test'
        self.assertEqual(self.result([e])['detection'],'observed')
        rep=report(); rep['host_group'][0]['host']='Test.other.test'
        self.assertEqual(self.result([e],rep=rep)['detection'],'no_matching_alert_observed')

    def test_reported_rtlo_pid_matches_only_its_rtlo_child(self):
        rep=tagged_report('T1036.002')
        step=rep['steps']['a']['steps'][0]
        step['output']={'stdout':'Started PID 5568'}
        e=event()
        e['rule']={'id':'92060','mitre':{'id':['T1036.002']}}
        e['data']['win']['eventdata'].update(
            processId='3636', parentProcessId='5568',
            parentImage='C:\\Users\\Public\\APT29Lab\\\u202ecod.3aka3.scr',
            commandLine='conhost.exe 0xffffffff -ForceV1')
        row=self.result([e],rep=rep)
        self.assertEqual((row['detection'],row['outcome'],row['rule_ids']),
                         ('observed','detected_labelled','92060'))
        for change in ('wrong_pid','no_rtlo','no_reported_pid'):
            altered=copy.deepcopy(e); altered_rep=copy.deepcopy(rep)
            if change=='wrong_pid': altered['data']['win']['eventdata']['parentProcessId']='9999'
            if change=='no_rtlo': altered['data']['win']['eventdata']['parentImage']='C:\\Users\\Public\\plain.exe'
            if change=='no_reported_pid': altered_rep['steps']['a']['steps'][0]['output']={'stdout':'started'}
            self.assertEqual(self.result([altered],rep=altered_rep)['detection'],
                             'no_matching_alert_observed',change)

    def test_agent_id_and_ip_still_required_with_custom_name(self):
        for field, value in (('id','001'),('ip','10.0.0.2')):
            e=event(); e['agent']['name']='CustomEnrollmentName'; e['agent'][field]=value
            self.assertEqual(self.result(archives=export([e],True))['matched_archive_event_count'],0)

    def test_registered_scheduled_action_matches_scheduler_spawned_alert(self):
        e=scheduled_action_event()
        rows=correlate(scheduled_report(),export([e]),'002',archives=export([e],True))['results']
        self.assertEqual(rows[0]['detection'],'no_matching_alert_observed')
        self.assertEqual(rows[1]['detection'],'observed')
        self.assertEqual(rows[1]['rule_ids'],'92052')
        self.assertEqual(rows[1]['matched_archive_event_count'],1)
        self.assertEqual(rows[1]['evidence'][0]['relation'],'scheduled_task_action')
        self.assertEqual(rows[1]['evidence'][0]['task_name'],'Lab')

    def test_t1105_file_creation_matches_exact_output_path_and_executor(self):
        e=file_creation_event()
        row=self.result([e],export([e],True),download_report())
        self.assertEqual(row['detection'],'observed')
        self.assertEqual(row['rule_ids'],'92203')
        self.assertEqual(row['matched_archive_event_count'],1)
        self.assertEqual(row['evidence'][0]['relation'],'file_created_by_executor')
        self.assertEqual(row['evidence'][0]['target_filename'],r'C:\BASLab\delivery-test\lab-note.ps1')

    def test_t1105_file_creation_rejects_other_pid_path_or_technique(self):
        for mismatch in ('pid','path','technique','output'):
            rep=download_report(); e=file_creation_event()
            if mismatch=='pid': e['data']['win']['eventdata']['processId']='999'
            if mismatch=='path': e['data']['win']['eventdata']['targetFilename']=r'C:\BASLab\delivery-test\other.ps1'
            if mismatch=='technique': rep['steps']['a']['steps'][0]['attack']['technique_id']='T1059.001'
            if mismatch=='output': rep['steps']['a']['steps'][0].pop('output')
            row=self.result([e],rep=rep)
            self.assertEqual(row['detection'],'no_matching_alert_observed',mismatch)

    def test_renamed_utility_staging_matches_reported_file_and_executor(self):
        e=renamed_utility_file_event()
        row=self.result([e],export([e],True),renamed_utility_report())
        self.assertEqual(row['detection'],'observed')
        self.assertEqual(row['rule_ids'],'92203')
        self.assertEqual(row['matched_archive_event_count'],1)
        self.assertEqual(row['evidence'][0]['relation'],'file_created_by_executor')

    def test_renamed_utility_staging_rejects_unrelated_file_events(self):
        for mismatch in ('pid','path','technique','command','output','status','path_suffix'):
            rep=renamed_utility_report(); e=renamed_utility_file_event()
            step=rep['steps']['a']['steps'][0]
            if mismatch=='pid': e['data']['win']['eventdata']['processId']='999'
            if mismatch=='path': e['data']['win']['eventdata']['targetFilename']=r'C:\BASLab\masquerade-test\other.exe'
            if mismatch=='technique': step['attack']['technique_id']='T1059.001'
            if mismatch=='command': step['command']='Get-Item -LiteralPath $dst'
            if mismatch=='output': step.pop('output')
            if mismatch=='status': step['status']=1
            if mismatch=='path_suffix': e['data']['win']['eventdata']['targetFilename']+= '.bak'
            row=self.result([e],rep=rep)
            self.assertEqual(row['detection'],'no_matching_alert_observed',mismatch)

    def test_scheduled_action_requires_name_action_parent_and_time(self):
        for mismatch in ('name','action','parent','time'):
            rep=scheduled_report(); e=scheduled_action_event()
            if mismatch=='name': rep['steps']['a']['steps'][1]['command']='schtasks.exe /Run /TN "Other"'
            if mismatch=='action': e['data']['win']['eventdata']['commandLine']=r'"C:\Windows\System32\cmd.exe" /c mkdir C:\BASLab\other'
            if mismatch=='parent': e['data']['win']['eventdata']['parentCommandLine']=r'C:\Windows\System32\svchost.exe -k netsvcs -p -s Other'
            if mismatch=='time': e['data']['win']['system']['systemTime']='2020-01-02T00:02:00Z'
            row=correlate(rep,export([e]),'002')['results'][1]
            self.assertEqual(row['detection'],'no_matching_alert_observed',mismatch)

    def test_overlapping_scheduled_runs_remain_ambiguous(self):
        rep=scheduled_report()
        second=copy.deepcopy(rep['steps']['a']['steps'][1]); second['link_id']='run2'; second['pid']=201
        rep['steps']['a']['steps'].append(second)
        rows=correlate(rep,export([scheduled_action_event()]),'002')['results']
        self.assertEqual(rows[1]['detection'],'ambiguous_review')
        self.assertEqual(rows[2]['detection'],'ambiguous_review')

    def test_rotated_gzip_dedup_and_endpoint_filter(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); day=remote_collect.stamp(START).astimezone().date()
            folder=root/str(day.year)/day.strftime('%b'); folder.mkdir(parents=True)
            e=event(); other=copy.deepcopy(e); other['agent']['id']='001'; other['id']='other'
            same_id=copy.deepcopy(e)
            same_id['data']['win']['system']['eventRecordID']='31221'
            same_id['data']['win']['eventdata']['image']=r'C:\BASLab\masquerade-test\lab-helper.exe'
            (root/'archives.json').write_text(json.dumps(e)+'\n'+json.dumps(same_id)+'\n'+json.dumps(other)+'\n')
            with gzip.open(folder/f'ossec-archive-{day.day:02}.json.gz','wt') as f: f.write(json.dumps(e)+'\n')
            result=remote_collect.collect(root,'002',remote_collect.stamp(START),remote_collect.stamp(END),'archives')
            self.assertEqual(result['event_count'],2)
            self.assertEqual({item['data']['win']['eventdata'].get('image') for item in result['events']},
                             {None,r'C:\BASLab\masquerade-test\lab-helper.exe'})
            self.assertEqual(len(result['files_scanned']),2)

    def test_missing_and_corrupt_files_are_not_silent_success(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            with self.assertRaises(FileNotFoundError): remote_collect.collect(root,'002',remote_collect.stamp(START),remote_collect.stamp(END),'archives')
            (root/'archives.json').write_text('{incomplete')
            result=remote_collect.collect(root,'002',remote_collect.stamp(START),remote_collect.stamp(END),'archives')
            self.assertEqual(result['collection_status'],'partial')
            self.assertEqual(result['event_count'],0)
            self.assertFalse(self.result(archives=result)['collection_complete'])

    def test_live_file_partial_tail_keeps_complete_records_and_marks_gap(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            (root/'archives.json').write_text(json.dumps(event())+'\n'+json.dumps(event())[:20])
            result=remote_collect.collect(root,'002',remote_collect.stamp(START),remote_collect.stamp(END),'archives')
            self.assertEqual(result['event_count'],1)
            self.assertEqual(result['collection_status'],'partial')
            self.assertEqual(result['incomplete_tail_files'],[str(root/'archives.json')])
            self.assertFalse(self.result(archives=result)['collection_complete'])

    def test_active_dated_archive_tail_is_rechecked_after_write_finishes(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            day=remote_collect.stamp(START).astimezone().date()
            dated=root/str(day.year)/day.strftime('%b')/f'ossec-archive-{day.day:02}.json'
            dated.parent.mkdir(parents=True)
            dated.write_bytes((json.dumps(event())+'\n').encode()+b'{"agent":')
            first=remote_collect.collect(root,'002',remote_collect.stamp(START),remote_collect.stamp(END),'archives')
            self.assertEqual(first['collection_status'],'partial')
            self.assertEqual(first['incomplete_tail_files'],[str(dated)])
            self.assertEqual(first['malformed_record_count'],0)
            dated.write_text(json.dumps(event())+'\n')
            later=remote_collect.collect(root,'002',remote_collect.stamp(START),remote_collect.stamp(END),'archives')
            self.assertEqual((later['collection_status'],later['event_count']),('success',1))

    def test_malformed_archive_lines_retain_valid_records_but_cannot_claim_completeness(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            (root/'archives.json').write_text(json.dumps(event())+'\n{incomplete\n')
            result=remote_collect.collect(root,'002',remote_collect.stamp(START),remote_collect.stamp(END),'archives')
            self.assertEqual((result['collection_status'],result['event_count'],result['malformed_record_count']),
                             ('partial',1,1))
            self.assertFalse(self.result(archives=result)['collection_complete'])
            (root/'archives.json').unlink()
            day=remote_collect.stamp(START).astimezone().date()
            previous=day-timedelta(days=1)
            old_file=root/str(previous.year)/previous.strftime('%b')/f'ossec-archive-{previous.day:02}.json'
            current_file=root/str(day.year)/day.strftime('%b')/f'ossec-archive-{day.day:02}.json'
            old_file.parent.mkdir(parents=True)
            current_file.parent.mkdir(parents=True,exist_ok=True)
            old_file.write_bytes(b'\x00'*3898)
            current_file.write_text(json.dumps(event())+'\n')
            result=remote_collect.collect(root,'002',remote_collect.stamp(START),remote_collect.stamp(END),'archives')
            self.assertEqual((result['collection_status'],result['event_count'],result['malformed_record_count']),
                             ('success',1,0))
            self.assertNotIn(str(old_file),result['files_scanned'])
            with current_file.open('ab') as f: f.write(b'\xff\xfe\x00\n')
            result=remote_collect.collect(root,'002',remote_collect.stamp(START),remote_collect.stamp(END),'archives')
            self.assertEqual((result['collection_status'],result['event_count'],result['malformed_record_count']),
                             ('partial',1,1))
            self.assertEqual(result['malformed_records'][0]['file'],str(current_file))
            row=self.result([event()],archives=result)
            self.assertEqual(row['outcome'],'detected_unlabelled')
            self.assertFalse(row['collection_complete'])

    def test_live_file_record_without_timestamp_is_flagged_partial(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            (root/'archives.json').write_text(json.dumps(event())+'\n'+json.dumps({'agent':{'id':'002'}}))
            result=remote_collect.collect(root,'002',remote_collect.stamp(START),remote_collect.stamp(END),'archives')
            self.assertEqual(result['collection_status'],'partial')
            self.assertEqual(result['malformed_record_count'],1)
            self.assertEqual(result['event_count'],1)

    def test_malformed_alert_line_still_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            (root/'alerts.json').write_text(json.dumps(event())+'\n{invalid\n')
            with self.assertRaises(ValueError):
                remote_collect.collect(root,'002',remote_collect.stamp(START),remote_collect.stamp(END),'alerts')

    def test_event_time_filter_keeps_lagged_alert_and_tracks_watermark(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            lagged=event(); lagged['timestamp']='2020-01-02T00:21:00Z'   # event in window, ingested 20 min late
            future=event(); future['id']='future'; future['timestamp']='2020-01-02T00:30:00Z'
            future['data']['win']['system']['systemTime']='2020-01-02T00:10:00Z'   # occurs after window end
            (root/'alerts.json').write_text(json.dumps(lagged)+'\n'+json.dumps(future)+'\n')
            result=remote_collect.collect(root,'002',remote_collect.stamp(START),remote_collect.stamp(END),'alerts')
            self.assertEqual(result['alert_count'],1)                                 # only the in-window event
            self.assertEqual(result['agent_watermark'],'2020-01-02T00:10:00+00:00')   # watermark passed the window end

    def test_queue_saturation_rules_are_reported(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            q=event(); q['id']='q'; q['rule']={'id':'203','description':'Events may be lost'}
            (root/'alerts.json').write_text(json.dumps(q)+'\n')
            result=remote_collect.collect(root,'002',remote_collect.stamp(START),remote_collect.stamp(END),'alerts')
            self.assertEqual(result['queue_alert_rule_ids'],['203'])

    def test_powershell_4104_matches_by_process_id(self):
        self.assertEqual(self.result([scriptblock_event(pid='100')],rep=tagged_report('T1082'))['evidence'][0]['relation'],'powershell_scriptblock')
        self.assertEqual(self.result([scriptblock_event(pid='999')],rep=tagged_report('T1082'))['detection'],'no_matching_alert_observed')

    def test_outcome_labelled_related_and_unlabelled(self):
        self.assertEqual(self.result([scriptblock_event(mitre='T1057')],rep=tagged_report('T1057'))['outcome'],'detected_labelled')
        self.assertEqual(self.result([scriptblock_event(mitre='T1057')],rep=tagged_report('T1057'))['wazuh_outcome'],'specific_detection')
        row=self.result([scriptblock_event(mitre='T1087')],rep=tagged_report('T1087.001'))
        self.assertEqual((row['outcome'],row['technique_match']),('detected_labelled','related'))
        self.assertEqual(self.result([scriptblock_event(mitre='T1082')],rep=tagged_report('T1033'))['outcome'],'detected_unlabelled')
        self.assertEqual(self.result([scriptblock_event(mitre='T1082')],rep=tagged_report('T1033'))['wazuh_outcome'],'generic_detection')

    def test_active_response_and_failure_do_not_establish_prevention(self):
        for status in (1, 124):
            with self.subTest(status=status):
                rep = tagged_report('T1057')
                rep['steps']['a']['steps'][0]['status'] = status
                alert = scriptblock_event(mitre='T1057')
                alert['rule']['groups'] = ['active_response']
                row = self.result([alert], rep=rep)
                self.assertEqual(row['outcome'], 'detected_labelled')
                self.assertEqual(row['caldera_status'], status)
                self.assertEqual(row['matched_alert_count'], 1)

    def test_failure_without_alert_remains_not_assessable(self):
        for status in (1, 124):
            rep = report()
            rep['steps']['a']['steps'][0]['status'] = status
            self.assertEqual(self.result(rep=rep)['outcome'], 'not_assessable')

    def test_dashboard_withdraws_legacy_prevention_without_mutating_source(self):
        row = {'outcome': 'prevented', 'caldera_status': 1, 'rule_ids': '123',
               'notes': ['original note']}
        run = {'run_id': 'old-run', 'meta': {}, 'result': {'results': [row]}}
        data = build_dashboard.build_data([run], [])
        flat = data['rows'][0]
        self.assertEqual(flat['outcome'], 'not_assessable')
        self.assertEqual(flat['legacy_outcome'], 'prevented')
        self.assertEqual(flat['rule_ids'], '123')
        self.assertEqual(row['outcome'], 'prevented')
        self.assertEqual(row['notes'], ['original note'])
        self.assertNotIn('prevented', build_dashboard.OUTCOME_ORDER)
        self.assertNotIn('prevented', build_dashboard.NAV_SCORE)
        self.assertNotIn('["Prevented",', build_dashboard.HTML_TEMPLATE)
        self.assertEqual(build_dashboard.navigator_layer(data['rows'])['techniques'], [])

    def test_s1_layer_skips_steps_without_s1_data_and_keeps_the_best_score(self):
        rows = [{'technique_id': 'T1033', 's1_assessment': 'not_collected', 's1_outcome': 'not_assessable'},
                {'technique_id': 'T1057', 's1_assessment': 's1_process_observed', 's1_outcome': 'telemetry_only'},
                {'technique_id': 'T1057', 's1_assessment': 's1_specific_indicator_observed',
                 's1_outcome': 'generic_detection', 's1_specific_indicators': ['Suspicious process']}]
        layer = build_dashboard.s1_navigator_layer(rows)
        self.assertEqual([(t['techniqueID'], t['score']) for t in layer['techniques']], [('T1057', 75)])
        self.assertIn('Suspicious process', layer['techniques'][0]['comment'])
        self.assertNotIn('#d03b3b', layer['gradient']['colors'])   # no red "missed" end for S1

    def test_run_summary_carries_s1_collection_status_only_when_collected(self):
        row = {'link_id': 'L1', 'outcome': 'telemetry_only', 'technique_id': 'T1057'}
        with_s1 = {'run_id': 'r1', 'meta': {}, 'result': {'results': [row]}, 's1_by_link': {},
                   's1_summary': {'explore_event_count': 4, 's1_explore_coverage_status': 'known_threat_stories_only'}}
        without = {'run_id': 'r2', 'meta': {}, 'result': {'results': [dict(row)]}}
        runs = build_dashboard.build_data([with_s1, without], [])['runs']
        self.assertEqual(runs[0]['s1']['explore_event_count'], 4)
        self.assertIsNone(runs[1]['s1'])

    def test_active_response_and_failed_execution_do_not_infer_prevention(self):
        for status in (1, 124):
            rep = tagged_report('T1057')
            rep['steps']['a']['steps'][0]['status'] = status
            for tag, expected in [('T1057', 'detected_labelled'), ('T1082', 'detected_unlabelled')]:
                alert = scriptblock_event(mitre=tag)
                alert['rule']['groups'] = ['active_response']
                row = self.result([alert], rep=rep)
                self.assertEqual(row['outcome'], expected)
                self.assertEqual(row['execution'], 'nonzero_status_review')
                self.assertEqual(row['caldera_status'], status)
                self.assertEqual(row['matched_alert_count'], 1)
                self.assertEqual(row['rule_ids'], '91815')
            self.assertEqual(self.result(rep=rep)['outcome'], 'not_assessable')

    def test_outcome_telemetry_only_from_archive(self):
        e=scriptblock_event()
        self.assertEqual(self.result(archives=export([e],True),rep=tagged_report('T1057'))['outcome'],'telemetry_only')

    def test_harness_artifact_excluded_from_scoring(self):
        row=self.result([scriptblock_event(text=r'C:\Users\u\AppData\Local\Temp\__PSScriptPolicyTest_x.ps1')],rep=tagged_report('T1057'))
        self.assertEqual(row['detection'],'no_matching_alert_observed')
        self.assertEqual(row['harness_alert_rule_ids'],'91815')
        self.assertEqual(self.result([scriptblock_event(rule_id='92213')],rep=tagged_report('T1057'))['detection'],'no_matching_alert_observed')

    def test_outcome_missed_requires_complete_collection(self):
        done=export([]); done['agent_watermark']='2020-01-02T00:06:00+00:00'; done['queue_alert_rule_ids']=[]
        self.assertEqual(correlate(tagged_report('T1057'),done,'002',archives=export([],True))['results'][0]['outcome'],'missed')
        partial=export([]); partial['agent_watermark']='2020-01-02T00:04:00+00:00'; partial['queue_alert_rule_ids']=[]
        self.assertEqual(correlate(tagged_report('T1057'),partial,'002',archives=export([],True))['results'][0]['outcome'],'not_assessable')

    def test_missing_caldera_agent_output_prevents_miss_but_preserves_detection(self):
        rep=tagged_report('T1057'); rep['caldera_agent_output_available']=False
        done=export([]); done['agent_watermark']='2020-01-02T00:06:00+00:00'; done['queue_alert_rule_ids']=[]
        result=correlate(rep,done,'002',archives=export([],True))
        self.assertEqual(result['results'][0]['outcome'],'not_assessable')
        self.assertFalse(result['results'][0]['collection_complete'])
        detected=correlate(rep,export([scriptblock_event(mitre='T1057')]),'002',archives=export([],True))
        self.assertEqual(detected['results'][0]['outcome'],'detected_labelled')

class OrchestrationTests(unittest.TestCase):
    def test_archive_snapshot_retries_partial_but_never_promotes_persistent_damage(self):
        import collection.collect_operation as collect_operation
        start,end=remote_collect.stamp(START),remote_collect.stamp(END)
        partial=export([],True,'partial')
        success=export([],True)
        with patch.object(collect_operation,'remote',side_effect=[json.dumps(partial),json.dumps(success)]) as fetch, \
             patch.object(collect_operation.time,'sleep') as pause:
            result=collect_operation.archive_snapshot(object(),'command','test-password','002',start,end)
        self.assertEqual(result['collection_status'],'success')
        self.assertEqual(fetch.call_count,2)
        pause.assert_called_once_with(1)
        with patch.object(collect_operation,'remote',side_effect=[json.dumps(partial)]*3) as fetch, \
             patch.object(collect_operation.time,'sleep') as pause:
            result=collect_operation.archive_snapshot(object(),'command','test-password','002',start,end)
        self.assertEqual(result['collection_status'],'partial')
        self.assertEqual(fetch.call_count,3)
        self.assertEqual(pause.call_count,2)

    def test_malformed_caldera_output_falls_back_to_output_free_report(self):
        import argparse
        import collection.collect_operation as collect_operation
        from unittest.mock import MagicMock
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            config=root/'config.json'
            config.write_text(json.dumps({'caldera_url':'http://lab:8888','wazuh_host':'lab',
                'windows_host':'Test','wazuh_agent_id':'002','collection_quiet_seconds':0}))
            args=argparse.Namespace(config=config,list=False,
                operation='338ef596-0594-4935-9938-d8485c33c8f1',out=root/'run')
            calls=[]
            def caldera_api(base,key,path,body=None):
                if path.endswith('/links'):
                    return []
                calls.append(body['enable_agent_output'])
                return None if body['enable_agent_output'] else report()
            alerts=export([]); alerts['agent_watermark']=END; alerts['queue_alert_rule_ids']=[]
            archives=export([],True)
            with patch.object(collect_operation,'api',side_effect=caldera_api), \
                 patch.object(collect_operation,'connect',return_value=MagicMock()), \
                 patch.object(collect_operation.getpass,'getpass',return_value='synthetic-test-only'), \
                 patch.object(collect_operation,'remote',side_effect=[str(datetime.now(timezone.utc).timestamp()),
                     json.dumps(alerts),json.dumps(archives)]), \
                 patch.object(collect_operation,'select_window',return_value=(
                     remote_collect.stamp(START),remote_collect.stamp(END),[])):
                collect_operation.run(args)
            self.assertEqual(calls,[True,False,False])
            metadata=json.loads((args.out/'run-metadata.json').read_text())
            result=json.loads((args.out/'results'/'results.json').read_text())['results'][0]
            self.assertFalse(metadata['caldera_agent_output_available'])
            self.assertFalse(metadata['collection_complete'])
            self.assertEqual(result['outcome'],'not_assessable')

    def test_host_mapping_selects_each_vm_and_preserves_single_vm_default(self):
        import collection.collect_operation as collect_operation
        config={'windows_host':'Test','wazuh_agent_id':'004',
                'wazuh_agent_ids':{'Test':'004','NASHUA':'005'}}
        self.assertEqual(collect_operation.collection_targets(report(), config), [('Test','004')])
        self.assertEqual(collect_operation.collection_targets(report(),
            {'windows_host':'Test','wazuh_agent_id':'004'}), [('Test','004')])
        rep=report()
        rep['host_group'].append({'paw':'b','host':'NASHUA','host_ip_addrs':['10.0.0.2']})
        second=copy.deepcopy(rep['steps']['a']['steps'][0]); second['link_id']='two'
        rep['steps']['b']={'steps':[second]}
        self.assertEqual(collect_operation.collection_targets(rep, config),
                         [('Test','004'),('NASHUA','005')])
        self.assertEqual(collect_operation.collection_targets(rep, config, 'nashua'),
                         [('NASHUA','005')])
        with self.assertRaisesRegex(ValueError, 'No Wazuh agent ID configured'):
            collect_operation.collection_targets(rep,
                dict(config, wazuh_agent_ids={'Test':'004'}))

    def test_two_host_operation_writes_separate_agent_scoped_runs(self):
        import argparse
        import collection.collect_operation as collect_operation
        from unittest.mock import MagicMock
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            config=root/'config.json'
            config.write_text(json.dumps({'caldera_url':'http://lab:8888','wazuh_host':'lab',
                'windows_host':'Test','wazuh_agent_id':'004',
                'wazuh_agent_ids':{'Test':'004','NASHUA':'005'},'collection_quiet_seconds':0}))
            args=argparse.Namespace(config=config,list=False,
                operation='338ef596-0594-4935-9938-d8485c33c8f1',out=root/'run')
            rep=report()
            rep['host_group'].append({'paw':'b','host':'NASHUA','host_ip_addrs':['10.0.0.2']})
            second=copy.deepcopy(rep['steps']['a']['steps'][0]); second['link_id']='two'
            rep['steps']['b']={'steps':[second]}
            def snapshot(agent, archive=False):
                data=export([], archive); data['agent_id']=agent
                data['agent_watermark']=END; data['queue_alert_rule_ids']=[]
                return json.dumps(data)
            outputs=[str(datetime.now(timezone.utc).timestamp()),snapshot('004'),snapshot('004',True),
                     str(datetime.now(timezone.utc).timestamp()),snapshot('005'),snapshot('005',True)]
            with patch.object(collect_operation,'api',return_value=rep), \
                 patch.object(collect_operation,'connect',return_value=MagicMock()), \
                 patch.object(collect_operation.getpass,'getpass',return_value='synthetic-test-only'), \
                 patch.object(collect_operation,'remote',side_effect=outputs), \
                 patch.object(collect_operation,'select_window',return_value=(
                     remote_collect.stamp(START),remote_collect.stamp(END),[])), \
                 patch.object(collect_operation.subprocess,'run',return_value=MagicMock(returncode=0)):
                collect_operation.run(args)
            for folder, host, agent in [('run-test-004','Test','004'),
                                        ('run-nashua-005','NASHUA','005')]:
                metadata=json.loads((root/folder/'run-metadata.json').read_text())
                self.assertEqual((metadata['windows_host'],metadata['wazuh_agent_id']),
                                 (host,agent))

    def test_one_run_writes_both_sources_and_results(self):
        import argparse
        import collection.collect_operation as collect_operation
        from unittest.mock import MagicMock
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            config=root/'config.json'
            config.write_text(json.dumps({'caldera_url':'http://lab:8888','wazuh_host':'lab',
                'windows_host':'Test','wazuh_agent_id':'002','collection_quiet_seconds':0}))
            args=argparse.Namespace(config=config,list=False,operation='338ef596-0594-4935-9938-d8485c33c8f1',out=root/'run')
            rep=report(); archives=export([event()],True)
            alerts=export([]); alerts['agent_watermark']=END; alerts['queue_alert_rule_ids']=[]
            with patch.object(collect_operation,'api',return_value=rep), \
                 patch.object(collect_operation,'connect',return_value=MagicMock()), \
                 patch.object(collect_operation.getpass,'getpass',return_value='synthetic-test-only'), \
                 patch.object(collect_operation,'remote',side_effect=[str(datetime.now(timezone.utc).timestamp()),json.dumps(alerts),json.dumps(archives)]), \
                 patch.object(collect_operation,'select_window',return_value=(remote_collect.stamp(START),remote_collect.stamp(END),[])):
                collect_operation.run(args)
            self.assertTrue((args.out/'wazuh-archives.json').exists())
            result=json.loads((args.out/'results'/'results.json').read_text())['results'][0]
            self.assertEqual(result['event_collection'],'confirmed')
            self.assertEqual(result['detection'],'no_matching_alert_observed')

    def test_quiet_period_does_not_claim_alert_completeness_from_archive_progress(self):
        import argparse
        import collection.collect_operation as collect_operation
        from unittest.mock import MagicMock
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            config=root/'config.json'
            config.write_text(json.dumps({'caldera_url':'http://lab:8888','wazuh_host':'lab',
                'windows_host':'Test','wazuh_agent_id':'002','collection_quiet_seconds':0}))
            args=argparse.Namespace(config=config,list=False,
                operation='338ef596-0594-4935-9938-d8485c33c8f1',out=root/'run')
            alerts=export([]); alerts['agent_watermark']='2020-01-02T00:04:00+00:00'
            archives=export([],True); archives['agent_watermark']='2020-01-02T00:06:00+00:00'
            with patch.object(collect_operation,'api',return_value=report()), \
                 patch.object(collect_operation,'connect',return_value=MagicMock()), \
                 patch.object(collect_operation.getpass,'getpass',return_value='synthetic-test-only'), \
                 patch.object(collect_operation,'remote',side_effect=[str(datetime.now(timezone.utc).timestamp()),
                     json.dumps(alerts),json.dumps(archives)]), \
                 patch.object(collect_operation,'select_window',return_value=(remote_collect.stamp(START),remote_collect.stamp(END),[])):
                collect_operation.run(args)
            metadata=json.loads((args.out/'run-metadata.json').read_text())
            result=json.loads((args.out/'results'/'results.json').read_text())['results'][0]
            self.assertEqual(metadata['collection_stop_reason'],'quiet_period')
            self.assertFalse(metadata['collection_complete'])
            self.assertEqual(result['outcome'],'not_assessable')

    def test_unrelated_vm_event_does_not_count_as_scenario_evidence(self):
        import collection.collect_operation as collect_operation
        matching=event()
        unrelated=copy.deepcopy(matching)
        unrelated['id']='record-2'
        unrelated['data']['win']['eventdata']['processId']='999'
        alerts=export([])
        one=collect_operation.matching_evidence_signatures(
            report(),alerts,export([matching],True),'002','Test')
        two=collect_operation.matching_evidence_signatures(
            report(),alerts,export([matching,unrelated],True),'002','Test')
        self.assertTrue(one)
        self.assertEqual(one,two)

    def test_new_matching_record_resets_quiet_wait(self):
        import argparse
        import collection.collect_operation as collect_operation
        from unittest.mock import MagicMock
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            config=root/'config.json'
            config.write_text(json.dumps({'caldera_url':'http://lab:8888','wazuh_host':'lab',
                'windows_host':'Test','wazuh_agent_id':'002','collection_quiet_seconds':30,
                'max_ingest_wait_seconds':90}))
            args=argparse.Namespace(config=config,list=False,
                operation='338ef596-0594-4935-9938-d8485c33c8f1',out=root/'run')
            matching=event()
            unrelated=copy.deepcopy(matching)
            unrelated['id']='unrelated'
            unrelated['data']['win']['eventdata']['processId']='999'
            later=copy.deepcopy(matching)
            later['id']='new-matching'
            snapshots=[export([matching],True),export([matching,unrelated],True),
                       export([matching,unrelated,later],True)]
            snapshots.extend([snapshots[-1],snapshots[-1]])
            remote_outputs=[str(datetime.now(timezone.utc).timestamp())]
            for archive in snapshots:
                remote_outputs.extend([json.dumps(export([])),json.dumps(archive)])
            clock=[0.0]
            def advance(seconds):
                clock[0]+=seconds
            with patch.object(collect_operation,'api',return_value=report()), \
                 patch.object(collect_operation,'connect',return_value=MagicMock()), \
                 patch.object(collect_operation.getpass,'getpass',return_value='synthetic-test-only'), \
                 patch.object(collect_operation,'remote',side_effect=remote_outputs), \
                 patch.object(collect_operation,'select_window',return_value=(remote_collect.stamp(START),remote_collect.stamp(END),[])), \
                 patch.object(collect_operation.time,'monotonic',side_effect=lambda:clock[0]), \
                 patch.object(collect_operation.time,'sleep',side_effect=advance):
                collect_operation.run(args)
            metadata=json.loads((args.out/'run-metadata.json').read_text())
            self.assertEqual(clock[0],60.0)
            self.assertEqual(metadata['collection_stop_reason'],'quiet_period')

class ConsoleTests(unittest.TestCase):
    def test_page_carries_the_last_job_even_when_finished(self):
        import reporting.serve_dashboard as serve_dashboard
        with patch.dict(serve_dashboard.JOBS,{'old':{'state':'done','log':[]}},clear=True):
            page=serve_dashboard.render_page()
        self.assertIn(b'"last_job": "old"',page)
        self.assertIn(b'"active_job": null',page)

    def test_finished_job_log_is_saved(self):
        import reporting.serve_dashboard as serve_dashboard
        with tempfile.TemporaryDirectory() as td, patch.object(serve_dashboard,'LOGS',Path(td)), \
             patch.dict(serve_dashboard.JOBS,{'j1':{'state':'done','log':['one','two'],'started':'20260101T000000Z'}},clear=True):
            serve_dashboard.save_log('j1','discovery')
            self.assertEqual((Path(td)/'20260101T000000Z-discovery-j1.log').read_text(encoding='utf-8'),'one\ntwo\n')

    def preflight_with(self,agent_control_output,extra=None):
        import reporting.serve_dashboard as serve_dashboard
        from unittest.mock import MagicMock
        with tempfile.TemporaryDirectory() as td:
            config=Path(td)/'config.json'
            config.write_text(json.dumps({'caldera_url':'http://lab:8888','wazuh_host':'lab','wazuh_user':'u',
                                          'windows_host':'WIN11-TEST01','wazuh_agent_id':'001',**(extra or {})}))
            caldera=MagicMock()
            caldera.return_value.agents.return_value=[{'paw':'tkjszy','group':'red','host':'WIN11-TEST01',
                'trusted':True,'last_seen':datetime.now(timezone.utc).isoformat()}]
            with patch.object(serve_dashboard,'CONFIG',config), patch.object(serve_dashboard,'Caldera',caldera), \
                 patch.object(serve_dashboard.collect_operation,'connect',return_value=MagicMock()), \
                 patch.object(serve_dashboard.collect_operation,'remote',return_value=agent_control_output):
                return {c['name']:c for c in serve_dashboard.preflight()}

    def test_preflight_passes_when_the_lab_is_ready(self):
        checks=self.preflight_with('   Agent ID:   001\n   Status:     Active\n')
        self.assertTrue(all(c['ok'] for c in checks.values()))
        self.assertIn('tkjszy',checks['Sandcat agent']['detail'])

    def test_preflight_fails_when_the_wazuh_agent_is_not_active(self):
        checks=self.preflight_with('   Agent ID:   001\n   Status:     Disconnected\n')
        self.assertTrue(checks['Caldera']['ok'])
        self.assertFalse(checks['Wazuh agent']['ok'])
        self.assertIn('Disconnected',checks['Wazuh agent']['detail'])

    def test_s1_check_is_optional_and_never_blocks_a_launch(self):
        with patch.dict('os.environ',{'BAS_S1_API_TOKEN':''}):
            checks=self.preflight_with('   Agent ID:   001\n   Status:     Active\n',{'s1_url':'https://s1.lab.test'})
        s1=checks['SentinelOne agent']
        self.assertFalse(s1['ok'])
        self.assertTrue(s1['optional'])
        self.assertIn('no S1 API token',s1['detail'])
        self.assertTrue(all(c['ok'] for name,c in checks.items() if name!='SentinelOne agent'))

class ScenarioRunnerTests(unittest.TestCase):
    def test_validate_spec_rejects_evasion_and_bad_fields(self):
        import collection.run_scenario as run_scenario
        good={'scenario':'discovery','name':'D','adversary_id':'c6946236-d4e4-4e4f-8dc7-433c84a702a3','planner':'atomic'}
        run_scenario.validate_spec(good)
        for bad in [dict(good,obfuscator='base64'),dict(good,platform='linux'),
                    {k:v for k,v in good.items() if k!='adversary_id'},dict(good,adversary_id='nope')]:
            with self.assertRaises(ValueError): run_scenario.validate_spec(bad)

    def test_installed_specs_load_and_are_plain_text(self):
        import collection.run_scenario as run_scenario
        for name in ('discovery','scheduled-task','renamed-utility','file-delivery','thief-lab',
                     'apt29-s1-step-1','apt29-s1-step-2','apt29-s1-step-3','apt29-s1-step-4'):
            spec=run_scenario.load_spec(run_scenario.HERE/'scenarios'/f'{name}.json')
            self.assertEqual(spec['obfuscator'],'plain-text')

    def test_apt29_specs_match_saved_stage_targets(self):
        import collection.run_scenario as run_scenario
        expected = [('SCRANTON', 'red'), ('SCRANTON', 'rtlo_group'),
                    ('NASHUA', 'day-1-lateral-movement'), ('SCRANTON', 'rtlo_group')]
        for stage, target in enumerate(expected, 1):
            spec = run_scenario.load_spec(run_scenario.HERE/'scenarios'/f'apt29-s1-step-{stage}.json')
            self.assertEqual((spec['target_host'], spec['target_group']), target)
            self.assertEqual(spec['source_name'], 'APT29 S1 Lab Facts')
        self.assertGreater(run_scenario.load_spec(run_scenario.HERE/'scenarios'/'apt29-s1-step-2.json')
                           ['operation_timeout_seconds'], 1800)

    def test_check_target_allows_only_configured_host(self):
        import collection.run_scenario as run_scenario
        now=datetime(2020,1,2,0,5,0,tzinfo=timezone.utc)
        ok=[{'paw':'tkjszy','group':'red','host':'WIN11-TEST01','trusted':True,'last_seen':'2020-01-02T00:04:30Z'}]
        self.assertEqual(run_scenario.check_target(ok,'red','WIN11-TEST01',now=now)['paw'],'tkjszy')
        for bad in [ok+[{'paw':'x','group':'red','host':'OTHER','trusted':True,'last_seen':'2020-01-02T00:04:30Z'}],
                    ok+[dict(ok[0],paw='second')],
                    [dict(ok[0],trusted=False)],[dict(ok[0],last_seen='2020-01-02T00:00:00Z')],[]]:
            with self.assertRaises(ValueError): run_scenario.check_target(bad,'red','WIN11-TEST01',now=now)

    def test_cleanup_status_and_operation_fields(self):
        import collection.run_scenario as run_scenario
        self.assertTrue(run_scenario.cleanup_status([{'cleanup':1,'status':0},{'cleanup':0,'status':1}])[0])
        ok,_,failed=run_scenario.cleanup_status([{'cleanup':1,'status':1}])
        self.assertFalse(ok); self.assertEqual(len(failed),1)
        f=run_scenario.operation_fields({'scenario':'d','adversary_id':'x'},'pid','sid','red')
        self.assertEqual((f['obfuscator'],f['adversary']['adversary_id'],f['group']),('plain-text','x','red'))

    def test_create_payload_sends_objects_not_bare_ids(self):
        # Caldera's setup_operation reads planner and source with .get('id') and the adversary with
        # .get('adversary_id'); bare id strings there made POST operations fail with HTTP 500.
        import collection.run_scenario as run_scenario
        f=run_scenario.operation_fields({'scenario':'d','adversary_id':'adv'},'planner-id','source-id','red')
        self.assertEqual(f['planner'],{'id':'planner-id'})
        self.assertEqual(f['source'],{'id':'source-id'})
        self.assertEqual(f['adversary'],{'adversary_id':'adv'})

@unittest.skipIf(build_dashboard.yaml is None, 'PyYAML is not installed')
class ScenarioTacticTests(unittest.TestCase):
    def test_scenario_cards_take_tactics_from_the_caldera_exports(self):
        specs = build_dashboard.load_scenarios(Path(__file__).resolve().parents[1] / 'scenarios')
        tactics_by_scenario = {s['scenario']: s['tactics'] for s in specs}
        expected = {'discovery': ['discovery'],
                    'file-delivery': ['command-and-control', 'execution'],
                    'renamed-utility': ['defense-evasion'],
                    'scheduled-task': ['persistence', 'execution'],
                    'thief-lab': ['collection', 'exfiltration']}
        for scenario, tactics in expected.items():
            self.assertEqual(tactics_by_scenario[scenario], tactics)
        for step in range(1, 5):
            self.assertTrue(tactics_by_scenario[f'apt29-s1-step-{step}'])

    def test_unreadable_export_is_skipped_and_repeats_are_listed_once(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, 'good.yaml').write_text('id: a1\natomic_ordering:\n- x\n- y\nabilities:\n x:\n  tactic: Defense Evasion\n'
                                                 ' y:\n  tactic: defense-evasion\n', encoding='utf-8')
            Path(folder, 'broken.yaml').write_text('id: b2\natomic_ordering: [x\n', encoding='utf-8')
            with patch('sys.stderr'):
                self.assertEqual(build_dashboard.load_tactics(folder), {'a1': ['defense-evasion']})

ARCHIVE_START = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)
ARCHIVE_END = datetime(2026, 12, 12, 12, 10, tzinfo=timezone.utc)


def archive_record(second):
    return {"timestamp": f"2026-12-12T12:00:{second:02d}+00:00",
            "agent": {"id": "005"}, "id": str(second)}


class RemoteArchiveTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.complete = json.dumps(archive_record(1)).encode() + b"\n"
        self.second = json.dumps(archive_record(2)).encode() + b"\n"
        self.partial = self.second[:-8]
        (self.root / "archives.json").write_bytes(self.complete + self.partial)

    def test_completed_active_line_is_included(self):
        with patch.object(remote_collect, "finish_active_line", return_value=self.second):
            result = remote_collect.collect(self.root, "005", ARCHIVE_START, ARCHIVE_END, "archives")
        self.assertEqual(result["collection_status"], "success")
        self.assertEqual(result["event_count"], 2)
        self.assertEqual(result["incomplete_tail_files"], [])

    def test_unfinished_active_line_remains_partial(self):
        with patch.object(remote_collect, "finish_active_line", side_effect=lambda _stream, raw: raw):
            result = remote_collect.collect(self.root, "005", ARCHIVE_START, ARCHIVE_END, "archives")
        self.assertEqual(result["collection_status"], "partial")
        self.assertEqual(result["event_count"], 1)
        self.assertEqual(result["incomplete_tail_files"], [str(self.root / "archives.json")])

if __name__=='__main__': unittest.main()
