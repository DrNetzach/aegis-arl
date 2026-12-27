"""Static packaging/check only. python -B freeze.py checks; --emit creates missing files without overwriting."""
import json,struct,itertools,sys,re,copy,hashlib
from pathlib import Path
from fixture_cases import *
from source_cases import rows,multi,ledger
# Fill link, fixture structure, and first-fault families not represented by archived binary.jsonl.
add('LINK-06-pure',6,'link-restriction',[B],[],[F('probe',I(6,0)+ret,1),T(I(6,0)+ret)],'B_LINK',(0,0),env=True)
simple('LINK-07-import',7,'link-restriction',[],I(7,0)+ret,expect='B_LINK',site=(0,0),env=True)
add('LINK-32-target',0x32,'link-restriction',[B],[yes],[F('probe',I(0x32,1)+ret,1),T(c0+ret)],'B_LINK',(0,0))
add('CYCLE-32',0x32,'callgraph',[B],[],[F('probe',I(0x32,0)+ret,1),T(I(0x32,0)+ret)],'B_CYCLE',(0,0))
# Candidate expectations depend on resolution of B4.2 (shape) vs B4.3 (typed stack); do NOT silently pick an oracle.
simple('PEND-23-rhs',0x23,'pending-code',[yes,nn(1)],c0+I(0x21,12)+c1+I(0x23)+ret,2,'pending: structural net effect vs wrong RHS type',(0,11))
private(0x41,[nn(2),yes],c0+I(0x30,2,1)+I(0x40,0,1,0,26)+c1+I(0x41,8)+c1+ret,1,[(N,'iter')],types=['list<i64>'],axis='pending-code',id='PEND-41-body-stack',expect='pending: body exit shape vs stack height',site=(0,21))
private(5,[yes],c0+I(5)+c0+ret,1,[],axis='pending-code',id='PEND-05-adjacency',expect='pending: invalid DROP adjacency has no specific code in B4.3',site=(0,3))
# G0 review also distinguishes link errors from duplicate fixture/distribution identities, and spec recommendations from results.
for r in cases:
    if r['id'].startswith('U-40'):
        r['expect']='pending: loop-entry shape in B4.2 vs local B_STACK in B4.3'
    if r['id'] in ('J-unpaired-21','J-unpaired-22'):
        r['note']='site is patch position replacing the required MERGE; first diagnostic location is not asserted.'
    if r['id']=='CYCLE-32':
        r['note']='site locates cycle edge only; canonical first diagnostic position not independently specified.'
    r['oracle_kind']='pending-resolution' if r['expect'].startswith('pending') else 'pre-execution-expectation'
    r['actual']='not_run'
    if r['id']=='L-06' or r['id']=='L-07':
        r['snapshot_template']='Use archived snapshot.json with project set to H(J(META.project)); authorized synthetic test path only.'
    if r['id'] in ('L-40','L-41','L-40-sample'):r['expected_coverage_if_later_executed']={'L-40':{'total':0,'selected':0,'done':0,'scope':'full'},'L-41':{'total':1,'selected':1,'done':1,'scope':'full'},'L-40-sample':{'total':1,'selected':1,'done':1,'scope':'sample'}}[r['id']]
# The part labelled site in JSON is always the focus/patch position rather than an asserted diagnostic.
for r in cases:r['focus_site']=r.pop('site')
for r in rows+multi:r['actual']='not_run'
for r in rows:
    if r['id'] in ('G0-L3-FIXED-SCALE','G0-L3-FIXED-LITERAL'):r['oracle_basis']='proposed (G0-00); final principal-spec location not frozen'
    elif r['id'].startswith(('G0-S2-LIST','G0-S2-DUP','G0-S3-','G0-L1-NAME','G0-L3-STATIC','G0-S1-')):r['oracle_basis']='G0 clarification candidate (see G0-00), not a new r1 runtime result'
# Extra executable-input recipes for EX-01..05. These operate at named contract boundaries, never on production keys or collection.
extra=[
 {'id':'EX01-extra-grant','base':'policy.test.json','action':'append distinct grant [env.read,spare,bool,fixture.alpha,fixture.check,1]; retain original','expect':'authorize only the declared flag; no additional probe requested','actual':'not_run'},
 {'id':'EX01-separate-verify','base':'B4-positive + M3-deny','action':'verify unchanged bytes, then call authorization on the valid program and empty grants','expect':'verify accept; authorize P_DENIED; zero collection, zero rules','actual':'not_run'},
 {'id':'EX02-conflict-merge','base':'source.jsonl:S4-TT plus its independently frozen canonical ARLB (not available here)','action':'In test mode let W0 be budget spent immediately before merge per precomputed trace. Run separately with limits W0+2 and W0+3, two predicates, memory sufficient. Do not derive W0 from tested VM.','expect':'first I_WORK spent W0; second E_CONFLICT spent W0+3; no task-summary charge. Requires frozen artifact/trace before execution.','actual':'blocked_fixture'},
 {'id':'EX03-order','base':'multimodule.jsonl:AG-0','action':'reverse the two sorted entries in project.rules and update snapshot.project. Feed as already canonical project, not an unconstrained builder hint.','expect':'reject before evaluation; must not silently sort. First code/phase to agree with canonical entry.','actual':'not_run'},
 {'id':'EX04-source-default','base':'M4-1','action':'remove style in source-project input only. Keep snapshot.project bound to the normalized project (style=snake_case).','expect':'accept source input; normalized project ID equals original; result completed/normal.','actual':'not_run'},
 {'id':'EX04-embedded-missing','base':'B4-positive','action':'remove META.project.style, encode complete JCS META and recompute section and container lengths; all else unchanged.','expect':'B_FORMAT, zero execution; no default inserted in embedded canonical project.','actual':'not_run'},
 {'id':'EX05-u64-upper','action':'isolated arithmetic check only: W=18446744073709551615; if abstract cost exceeds W, return explicit over flag or exact wider W+1; never wrap to 0','expect':'over, not zero or affordable; no actual max-sized workload','actual':'not_run'}]
# Full matrix of normative operand categories. N/A is for categories that cannot be separately violated by this instruction with otherwise valid prefix/shape.
no_input={1,2,6,7}; no_type=no_input|{5,0x41}
ctrl={0x21,0x22,0x23,0x33,0x40,0x41}
def matrix():
    out=[]
    for o,n in ops.items():
        rs=[r for r in cases if r['focus']==n]
        select=lambda axes:[r['id'] for r in rs if r['axis'] in axes]
        def val(xs,other):return xs if xs else other
        out.append({'opcode':f'{o:02X}','name':n,'legal_binary':L(o),'other_legal':list(i for i in select(['legal','boundary']) if i!=L(o)),
            'wrong_type':val(select(['wrong-type']), 'n/a: no operand type constraint' if o in no_type else ['PEND-23-rhs'] if o==0x23 else 'remaining'),
            'underflow':val(select(['underflow']),'n/a: no input operand' if o in no_input|{0x41} else 'n/a as isolated valid prefix: CALL/BUILTIN returns one' if o==5 else 'structural no-isolated-underflow: valid SC prefix preserves left and adds right; coverage of broken shape is separate' if o==0x23 else 'remaining'),
            'bad_immediate':val(select(['bad-immediate','bad-target']), 'n/a: no immediate' if o not in fmts else 'remaining'),
            'truncated_immediate':val(select(['truncated-immediate']),'n/a: no immediate'),
            'region_structure':val(select(['unpaired-region','crossing-regions','bad-target','early-return','pending-code']), 'n/a: no control target or region' if o not in ctrl else 'remaining'),
            'extra_link_and_stack':select(['link-restriction','extra-stack','inactive-local','duplicate-init','readonly-local','callgraph','first-error']),
            'physical_run':'not_run'})
    return out
# Freeze original row identity and independent review class. Original fixtures and their negatives are never executed.
families=['source','multimodule','binary','migration','budget','contracts']
def original():
    table=[]
    groups={g:([json.loads(x) for x in (SRC/'vectors'/(g+'.jsonl')).read_bytes().splitlines()] if g in families[:4] else read(g+'.json')) for g in families}
    for g,xs in groups.items():
        for x in xs:
            id=x['id']; s=x.get('new',x); facts=[]
            if g in ('source','multimodule','migration'):
                p=s['project'];ss=s.get('sources') or {p['entry']:s['source']}
                assert all(H(ss[m['path']].encode())==m['digest'] for m in p['modules'])
                assert H(J(p))==s['snapshot']['project'];facts+=['source module locks and snapshot project binding match']
            if g=='binary':
                b=bytes.fromhex(x['hex']);facts+=['hex decoded; 17 fixture-specific structural shapes and expected categories inspected (not a verifier invocation)']
            if g=='migration':
                b=bytes.fromhex(x['frame5']);a,c,d=struct.unpack('>III',b[:12]);assert len(b)==12+a+c+d;facts+=['three big-endian boundaries; five guard/expect cases compared to C3 verdicts; full C3 transfer not proven']
            if g=='budget':
                w=m=rc=0;stop=None
                for j,(dw,dm) in enumerate(zip((45,3,2,2,1,2,2),(7271,160,80,0,0,0,0))):
                    if w+dw>int(x['work']):stop='I_WORK';break
                    if m+dm>int(x['memory']):stop='I_MEMORY';break
                    w+=dw;m+=dm;rc+=j==1
                assert x['expect']=={'code':stop,'allocated':str(m),'spent':str(w),'rule_count':rc,'overall':'unknown' if stop else 'normal'}
                facts+=['independent atomic W/M first-failure ledger matches five expected fields']
            if g=='contracts':
                y=read(x['part']+'.json')
                for key,val in x['changes'].items():
                    addr=y;tokens=key.split('/')[1:]
                    for tok in tokens[:-1]:addr=addr[int(tok) if isinstance(addr,list) else tok]
                    tok=tokens[-1];addr[int(tok) if isinstance(addr,list) else tok]=val
                facts+=['all pointers applied to individual fresh base; boundary and declared expected category inspected']
            if g=='source':facts+=['source and expected partial projection compared by case family; structural checks do not implement the language']
            if g=='multimodule':facts+=['fixed declaration/label order, visibility or aggregate projection reviewed']
            table.append({'family':g,'id':id,'row_jcs_sha256':H(J(x)),'checked_static':facts,'expected':x.get('expect',{'legacy':x.get('expect5'),'candidate':s.get('expect')}),'actual':'not_run'})
    assert len(table)==len({r['id'] for r in table})==225
    return table
def verify():
    ids=set()
    for r in cases:
        assert r['id'] not in ids;ids.add(r['id']);b=bytes.fromhex(r['hex']);assert H(b)==r['sha256']
        assert b[:8]==bytes.fromhex('41524c4201000601');total,*lengths=struct.unpack_from('<6I',b,8)
        assert total==len(b)==32+sum(lengths);ofs=32;parts=[]
        for sz in lengths:parts.append(b[ofs:ofs+sz]);ofs+=sz
        objs=[json.loads(s) for s in parts[:4]];assert all(J(x)==y for x,y in zip(objs,parts))
        meta,cs,fn,ru=objs;assert len(ru)==1;expected_pc=0
        for f in fn:assert f['offset']==expected_pc;expected_pc+=f['size']
        assert expected_pc==lengths[4]
        if r['axis']=='legal' and r['id'].startswith('L-') and r['id'] in {L(o) for o in ops}:
            o=next(o for o in ops if L(o)==r['id']);fi,pc=locations[o];block=parts[4];assert block[fn[fi]['offset']+pc]==o
            r['focus_site']=[fi,pc]
    assert {r['focus'] for r in cases if r['expect']=='accept'}==set(ops.values())
    assert len({r['id'] for r in rows+multi})==len(rows)+len(multi)
    for s in rows+multi:
        p=s['project'];ss=s.get('sources') or {p['entry']:s['source']}
        assert all(H(ss[m['path']].encode())==m['digest'] for m in p['modules'])
        assert H(J(p))==s['snapshot']['project']
    return original()
def lines(x):return b''.join(J(el)+b'\n' for el in x)
def main():
    originals=verify();mx=matrix();nneg=sum(r['expect']!='accept' and r['oracle_kind']!='pending-resolution' for r in cases);nacc=sum(r['expect']=='accept' for r in cases);npend=len(cases)-nacc-nneg
    records={'原225条静态对照.jsonl':lines(originals),'合成字节码.jsonl':lines(cases),'逐码覆盖矩阵.jsonl':lines(mx),'补充源码.jsonl':lines(rows),
        '补充多模块.jsonl':lines(multi),'既有夹具勘误.jsonl':lines(ledger),'宿主补充用例.jsonl':lines(extra)}
    summary=f"""# G0-03 独立测试向量（静态封存，不是运行报告）
本目录与原 0.6-架构审定稿并列，原件不被替换。原件仍是 r1；新条款参考上一级 G0-00 语义审查、G0-01-02 执行与信任审查以及总报告的裁定。对新勘误的预期不能倒算为原 r1 的实跑通过，更不能代替重建后的规范身份或授权发行。
- 原 225 行均保留 ID、行对象 JCS 摘要、核对边界及原期望。计数 165/10/17/5/9/19。在原 17 个裸字节码夹具中只有 2 个预期接收，覆盖读字段、返回、OR_SC、MERGE。
- 新字节码 {len(cases)} 条：{nacc} 条预期独立验证接受、{nneg} 条有拒绝类别，{npend} 条尚待决定拒绝类别。29/29 指令各有手写 B3 指令片段和明确 legal 目标，不是 29/29 运行通过；18 个库编号都有合法夹具。条件真值属于手算预测，未执行；READ/MISS 只使用模板中的合成字段。不同夹具互相独立，不应累积假想授权或发布水位。
- 逐码矩阵按类型、下溢、立即数/截断、结构、模块和局部约束分栏；N/A 不是通过，跨上下文组合不等于单指令下溢。focus_site 是被审查/变异的位置 [函数索引,函数内字节偏移]，不是声称实际返回的诊断位置。多个表错或结构错的第一诊断位置尚需主规范固定，不能贸然给实现打勾。
- 补充 {len(rows)} 条带项目/完整锁/快照的源码、{len(multi)} 条菱形模块用例（导出、私有、环）、{len(ledger)} 行历史勘误、{len(extra)} 行 EX-01..05 宿主测试安排。计数勿与原 225 重叠。新源码覆盖 G0-00 的命名、舍入、三态/领域先验、抽样及静态阶段例，并拆出控制组。G0-L3-FIXED-* 标有哪项仍待 r2 主规范裁定。
- 编码器只把人工指定的字节串与元数据打成解码即得的 ARLB 文件；它不解析 ARL，不执行指令，不模拟被测验证器或创建验证签名。所有新 binary 的源锁是明示的不透明合成锁，不证明这些字节由同名源编译。合成期望不得走生产加载入口。
- 已核实每个新增容器的魔数/版本、总长、五区边界、四个 JCS 段、FUNC 全覆盖、哈希；逐码锚点所在字节实际为该 opcode；所有新源码绑定已重算。独立测算 T1a W=57、M=7511，9 组预算各五字段一致。原 180 组 project+snapshot 的 360 次 Schema 检查没有失败；6 原件（project/snapshot/report/replay/manifest/trust）结构、JCS、锚点绑定分别复核；Schema 不是跨字段或运行证明。
- 待办：补全所有拒绝情形的规范唯一 code/首错精确位置，特别是 DROP 非紧邻位置、SC/MERGE 右区结构与类型错误、FOR/NEXT 入口/退出高度；对照逐码矩阵再封内部件。EX02 的合并收费反例待独立封存该源的规范 ARLB 和绝对预算。另有 F01–F10、双平台、历史双端、隔离发行正例、性能尚未运行。不得据此宣称 G0 所有审批均已冻结，或语言已发布。
    
## 复核
在本目录执行 \`python -B freeze.py\`：只读核对冻结字节、源锁、每组摘要和文件清单，不启动任何语言、系统采集或网络请求。\`--emit\` 是初次封存模式，只能新建缺失文件；已有不一致文件立即失败，不覆盖。根目录 r1 必须在相邻位置。每行 UTF-8 单对象 + LF；文件名所示格式为审查附件，只有解出的 hex 原字节才是 ARLB。新增期望中上层元数据（actual、note、oracle_basis）不要作为语言输入。
"""
    records['说明.md']=summary.encode()
    all_sources=['fixture_core.py','fixture_cases.py','source_cases.py','freeze.py']
    sh={k:hashlib.sha256(b).hexdigest() for k,b in records.items()}|{k:hashlib.sha256((HERE/k).read_bytes()).hexdigest() for k in all_sources}
    records['附件SHA256.txt']=''.join(v+'  '+k+'\n' for k,v in sorted(sh.items())).encode()
    emit='--emit' in sys.argv
    for k,v in records.items():
        path=HERE/k
        if path.exists():assert path.read_bytes()==v,('different: refusing to overwrite',k)
        elif emit:
            with path.open('xb') as f:f.write(v)
        else:raise FileNotFoundError(path)
    print('structure and receipts only:',len(originals),'archived;',len(cases),'binary;',nacc,'expect accept;',nneg,'expect reject;',npend,'unresolved;',len(mx),'opcode rows;',len(rows),'source;',len(multi),'module;',len(sh),'sealed files excl. receipt; runtime not run')
if __name__=='__main__':main()

