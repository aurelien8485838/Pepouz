"""Initial, finite Ads root review on a trusted offline operator PC only."""
import ads_delegate_scope as scoped
import ads_pages_layout as layout
import ads_pages_worker as worker
import recovery
import renewal_authorization as renewal
import trust_policy as trust


def create(previous, previous_pins, direct, direct_pin, root, root_pin,
           delegate, peer, psl, psl_pin, now, expires, generations, sign_root,
           *, rights_reviewed=False):
    """Authenticate the predecessor; sign only the exact reviewed initial scope."""
    if rights_reviewed is not True:raise ValueError("explicit exact corpus and rights review required")
    layout.validate_pins(previous_pins)
    if layout.identity(previous)!=previous_pins:raise ValueError("predecessor pins differ")
    floor=layout.generation(previous)
    if (not trust.number(now) or not trust.number(expires) or
        not now+30*renewal.DAY<expires<=now+scoped.MAX_SCOPE_MS or
        type(generations) is not int or not 2<=generations<=scoped.MAX_GENERATIONS or
        floor+generations>trust.MAX):
        raise ValueError("finite initial mandate bounds")
    if not trust.hexhash(psl_pin):raise ValueError("independent PSL pin required")
    keys={"advertising":delegate,"security":peer}
    identities={trust.identity(root,root_pin)[0],trust.identity(direct,direct_pin)[0]}
    if len(identities)!=2:raise ValueError("direct key is not root")
    entries={}
    for family,key in keys.items():
        pin=trust.digest(key);identity,_=trust.identity(key,pin)
        if identity in identities:raise ValueError("independent root, direct and family keys required")
        identities.add(identity)
        entries[family]={"key_sha256":pin,"modulus_id":identity,"floor":floor if family=="advertising" else 0,
                         "source":"adaway" if family=="advertising" else "offline-security"}
    body=previous[layout.BODY];body_pin=trust.digest(body)
    prior=recovery._single("advertising",(previous[layout.MANIFEST],body),
        {"advertising":(direct,"adaway",direct_pin,body_pin),
         "security":(peer,"offline-security",entries["security"]["key_sha256"],body_pin)},
        psl,psl_pin,now,floor-1)
    if prior["sequence"]!=floor:raise ValueError("direct predecessor identity")
    policy={"schema":"pepouz.filterlab.trust.rehearsal.v1","epoch":1,"issued_ms":now,
            "expires_ms":expires,"previous_sha256":None,"families":entries,"revoked":[]}
    doc=trust.canonical(policy);checkpoint=(1,trust.digest(doc))
    approval={"schema":"pepouz.filterlab.unchanged-renewal.authorization.v1","family":"advertising",
        "policy_sha256":checkpoint[1],"source":"adaway","key_sha256":entries["advertising"]["key_sha256"],
        "body_sha256":body_pin,"attribution_sha256":trust.digest(previous[layout.ATTR]),"psl_sha256":psl_pin,
        "issued_ms":now,"expires_ms":expires,"minimum_sequence":floor+1,
        "maximum_sequence":floor+generations,"rights_reviewed":True}
    auth=trust.canonical(approval);auth_pin=trust.digest(auth)
    sig=sign_root(doc)
    trust.verify(doc,sig,root,root_pin,checkpoint,keys,now)
    auth_sig=sign_root(auth)
    args=dict(policy_document=doc,policy_signature=sig,root_key=root,root_pin=root_pin,
        checkpoint=checkpoint,family_keys=keys,authorization=auth,authorization_signature=auth_sig,
        authorization_pin=auth_pin,now_ms=now)
    scope,_,_=scoped.prepare(**args)
    scope_sig=sign_root(scope);scope_pin=trust.digest(scope)
    scoped.verify_public_scope(scope_sig,scope_pin,**args)
    record={"schema":worker.SCHEMA,"root_sha256":root_pin,"policy_epoch":1,
            "policy_sha256":checkpoint[1],"authorization_sha256":auth_pin,
            "scope_sha256":scope_pin,"psl_sha256":psl_pin,"accepted_sequence":floor,
            "snapshot_sha256":previous_pins}
    # PSL read again before packaging, never a secret.
    psl_bytes=worker.bounded(psl,worker.PUBLIC_INPUTS["public_suffix_list.dat"])
    if trust.digest(psl_bytes)!=psl_pin:raise ValueError("PSL changed during review")
    files={"root-public.pem":root,"policy.json":doc,"policy.sig":sig,"advertising-public.pem":delegate,
           "security-public.pem":peer,"authorization.json":auth,"authorization.sig":auth_sig,
           "scope-v2.sig":scope_sig,"public_suffix_list.dat":psl_bytes}
    report={"schema":"pepouz.offline-ads-root-review.v1","record_sha256":worker.record_identity(record),
            "scope_sha256":scope_pin,"sequence_floor":floor,"maximum_sequence":floor+generations,
            "expires_ms":expires,"publication_authorized":False,"operational_approval":False}
    return files,record,report
