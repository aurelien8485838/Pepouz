# Operator/constant mutation of production modules, run against their own tests, two at a time.
import ast,random,subprocess,sys,shutil,os,tempfile,concurrent.futures as cf
SRC=os.getcwd()
T={
'filter-lab/ads_remote_state.py':['test_ads_remote_state','test_publication_guards','test_ads_mandate_succession'],
'filter-lab/ads_pages_worker.py':['test_ads_pages_worker','test_publication_guards','test_ads_pages_checkpoint'],
'filter-lab/ads_pages_publish.py':['test_ads_pages_checkpoint','test_publication_guards','test_ads_remote_state','test_ads_mandate_succession'],
'filter-lab/ads_pages_checkpoint.py':['test_ads_pages_checkpoint','test_ads_remote_state'],
'filter-lab/trust_policy.py':['test_trust_policy','test_renewal_authorization','test_ads_delegate_scope'],
'filter-lab/renewal_authorization.py':['test_renewal_authorization','test_ads_pages_worker'],
'filter-lab/ads_delegate_scope.py':['test_ads_delegate_scope','test_ads_mandate_succession'],
'filter-lab/ads_mandate_succession.py':['test_ads_mandate_succession'],
'filter-lab/ads_delegated_monitor.py':['test_ads_delegated_monitor'],
'filter-lab/sequence_journal.py':['test_ads_remote_state','test_renewal_process','test_recovery','test_signing_plan'],
}
C={ast.Lt:ast.LtE,ast.LtE:ast.Lt,ast.Gt:ast.GtE,ast.GtE:ast.Gt,ast.Eq:ast.NotEq,ast.NotEq:ast.Eq,ast.Is:ast.IsNot,ast.IsNot:ast.Is,ast.In:ast.NotIn,ast.NotIn:ast.In}
def sites(tree):
    o=[]
    for n in ast.walk(tree):
        if isinstance(n,ast.Compare):
            for i,x in enumerate(n.ops):
                if type(x) in C:o.append((n,'cmp',i))
        elif isinstance(n,ast.BoolOp):
            o.append((n,'bool',0));o+= [(n,'drop',i) for i in range(len(n.values))]
        elif isinstance(n,ast.UnaryOp) and isinstance(n.op,ast.Not):o.append((n,'not',0))
        elif isinstance(n,ast.If) and any(isinstance(b,ast.Raise) for b in n.body):o.append((n,'noraise',0))
    return o
def mutate(src,k):
    t=ast.parse(src);n,w,i=sites(t)[k];line=n.lineno
    before=ast.unparse(n).split('\n')[0]
    if w=='cmp':n.ops[i]=C[type(n.ops[i])]()
    elif w=='bool':n.op=ast.And() if isinstance(n.op,ast.Or) else ast.Or()
    elif w=='drop':del n.values[i]
    elif w=='not':n.op=ast.UAdd();n.op=ast.Not();n.operand=ast.UnaryOp(ast.Not(),n.operand)
    elif w=='noraise':n.test=ast.Constant(False)
    if w=='drop' and len(n.values)==1:n.values.append(n.values[0])
    return ast.unparse(t),f"{line} {w}{i} {before[:150]}"
def run(a):
    f,k,wd=a
    src=open(f'{SRC}/{f}').read();new,desc=mutate(src,k)
    d=wd.pop()
    try:
        open(f'{d}/{f}','w').write(new)
        try:r=subprocess.run([sys.executable,'-B','-m','unittest','-f']+T[f],cwd=d+'/filter-lab/tests',capture_output=True,timeout=300,env=dict(os.environ,PYTHONPATH=d+'/filter-lab'))
        except subprocess.TimeoutExpired:return f,desc,'tue'
        return f,desc,'SURVIT' if r.returncode==0 else 'tue'
    finally:open(f'{d}/{f}','w').write(src);wd.append(d)
if __name__=='__main__':
    only=[sys.argv[1]];part,parts=int(sys.argv[2]),int(sys.argv[3])
    wd=[]
    for i in range(4):
        d=tempfile.mkdtemp(prefix='mut');shutil.copytree(SRC,d+'/r',ignore=shutil.ignore_patterns('.git','app','native','node_modules'));wd.append(d+'/r')
    jobs=[];rng=random.Random(20261225)
    for f in T:
        if not f.endswith('/'+only[0]+'.py'):continue
        n=len(sites(ast.parse(open(f'{SRC}/{f}').read())));ks=list(range(n));rng.shuffle(ks);jobs+=[(f,k,wd) for k in ks[part::parts]];print('SITES',f,n,flush=True)
    with cf.ThreadPoolExecutor(4) as p:
        for r in p.map(run,jobs):print(*r,sep=' | ',flush=True)
