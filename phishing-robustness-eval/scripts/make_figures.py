import pandas as pd, numpy as np, matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
R='results/'
plt.rcParams.update({'font.size':8,'font.family':'serif','axes.spines.top':False,'axes.spines.right':False,'axes.grid':True,'grid.alpha':.25,'figure.dpi':200})
C={'tfidf_lgbm':'#1f77b4','distilbert':'#d95f02'}
N={'tfidf_lgbm':'TF-IDF + LightGBM','distilbert':'DistilBERT'}
# Fig1 external
e=pd.read_csv(R+'external_summary.csv')
lab={('PF_seed_human','Phishing'):'PF human\nphishing',('PF_llm_2026','Phishing'):'PF LLM\nphishing',('Nigerian_Fraud','scam'):'Nigerian\nscam',('Enron','spam(1)'):'Enron\nspam',('Ling','spam(1)'):'Ling\nspam',
('PF_seed_human','Valid'):'PF human\nvalid',('PF_llm_2026','Valid'):'PF LLM\nvalid',('Enron','ham(0)'):'Enron\nham',('Ling','ham(0)'):'Ling\nham'}
fig,ax=plt.subplots(1,2,figsize=(7.2,2.6),gridspec_kw={'width_ratios':[5,4]})
for a,keys,title in [(ax[0],list(lab)[:5],'Recall on malicious mail (higher is better)'),(ax[1],list(lab)[5:],'False-positive rate on benign mail (lower is better)')]:
    for i,m in enumerate(['tfidf_lgbm','distilbert']):
        v=[];lo=[];hi=[]
        for k in keys:
            r=e[(e.dataset==k[0])&(e.group==k[1])&(e.model==m)].iloc[0]
            v.append(r.flagged);lo.append(r.flagged-r.ci_lo);hi.append(r.ci_hi-r.flagged)
        x=np.arange(len(keys))+(i-.5)*.38
        a.bar(x,v,.36,yerr=[lo,hi],color=C[m],label=N[m],capsize=1.5,error_kw={'lw':.7})
    a.set_xticks(range(len(keys)));a.set_xticklabels([lab[k] for k in keys],fontsize=6.5);a.set_title(title,fontsize=8);a.set_ylim(0,1.2 if a is ax[0] else .4)
ax[0].set_ylabel('Share flagged');ax[0].legend(fontsize=6.5,frameon=False,loc='upper center',ncol=2)
plt.tight_layout();plt.savefig('paper/figures/fig1_external.pdf');plt.close()
# Fig2 PPV vs prevalence
p=pd.read_csv(R+'ppv_table.csv')
sc={'Nazario phishing + test ham':('-','Nazario + test ham'),'PhishFuzzer human':('--','PF human'),'PhishFuzzer LLM-2026':('-.','PF LLM'),'Nazario phishing + Enron ham':(':','Nazario + Enron ham')}
pi=np.logspace(-3,np.log10(.5),200)
fig,ax=plt.subplots(1,2,figsize=(7.2,2.7),sharey=True)
for a,m in zip(ax,['tfidf_lgbm','distilbert']):
    for s,(ls,l) in sc.items():
        r=p[(p.model==m)&(p.scenario==s)].iloc[0]
        a.plot(pi,r.tpr*pi/(r.tpr*pi+r.fpr*(1-pi)),ls=ls,color=C[m],label=l,lw=1.3)
    a.set_xscale('log');a.set_xlabel('Phishing prevalence');a.set_title(N[m],fontsize=8)
    for v in (.01,.05): a.axvline(v,color='gray',lw=.5)
    a.set_xticks([.001,.01,.05,.5]);a.set_xticklabels(['0.1%','1%','5%','50%']);a.legend(fontsize=6,frameon=False,loc='lower right');a.set_ylim(0,1.02)
ax[0].set_ylabel('PPV')
plt.tight_layout();plt.savefig('paper/figures/fig2_ppv.pdf');plt.close()
# Fig3 good word
g=pd.read_csv(R+'goodword_multiseed_summary.csv')
fig,ax=plt.subplots(1,2,figsize=(7.2,2.6),sharey=True)
for a,t,ti in zip(ax,['Nazario (test)','PhishFuzzer human'],['Nazario phishing','PhishFuzzer human phishing']):
    d=g[(g.target==t)&(g.vocab=='ham-words')]
    for m,pos,ls,l,col in [('tfidf_lgbm','append','-','TF-IDF (append = prepend)',C['tfidf_lgbm']),('distilbert','append','--','DistilBERT append',C['distilbert']),('distilbert','prepend',':','DistilBERT prepend',C['distilbert'])]:
        q=d[(d.model==m)&(d.pos==pos)].sort_values('k')
        a.errorbar(q.k,q.evasion_mean*100,yerr=q.evasion_sd*100,ls=ls,marker='o',ms=3,color=col,label=l,capsize=2,lw=1.3)
    a.set_xticks([25,50,100]);a.set_xlabel('Benign words added (k)');a.set_title(ti,fontsize=8);a.set_ylim(0,105)
ax[0].set_ylabel('Evasion (% of detected emails)');ax[0].legend(fontsize=6.5,frameon=False,loc='upper left')
plt.tight_layout();plt.savefig('paper/figures/fig3_goodword.pdf');plt.close()
# Fig4 rewrite evasion
r=pd.read_csv(R+'llm_rewrite_results.csv')
fig,ax=plt.subplots(1,2,figsize=(7.2,2.6),sharey=True)
st=['paraphrase','formal','informal','conversational','ALL']
for a,s,ti in zip(ax,['nazario','PF_human'],['Nazario phishing','PhishFuzzer human phishing']):
    for i,m in enumerate(['tfidf_lgbm','distilbert']):
        v=[];lo=[];hi=[]
        for k in st:
            q=r[(r.source==s)&(r.model==m)&(r.attack==k)].iloc[0]
            c=q.cond_evasion*100
            v.append(c);lo.append(max(0,c-q.ci_lo*100));hi.append(max(0,q.ci_hi*100-c))
        a.bar(np.arange(5)+(i-.5)*.38,v,.36,yerr=[lo,hi],color=C[m],label=N[m],capsize=1.5,error_kw={'lw':.7})
    a.set_xticks(range(5));a.set_xticklabels(['para-\nphrase','formal','informal','conver-\nsational','all'],fontsize=7);a.set_title(ti,fontsize=8)
ax[0].set_ylabel('Conditional evasion (%)');ax[0].legend(fontsize=6.5,frameon=False)
plt.tight_layout();plt.savefig('paper/figures/fig4_rewrite.pdf');plt.close()
print('ok')
