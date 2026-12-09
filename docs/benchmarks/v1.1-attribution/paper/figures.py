"""Reproducible vector figures. Inputs: metrics.json from the offline verifier."""
from pathlib import Path
import os
import pymupdf
from reportlab.pdfgen import canvas
from reportlab.lib.colors import HexColor
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont

INK="#162E39"
DIM="#496270"
BLUE="#155AA9"
TEAL="#00776D"
AMBER="#BD6A10"
LIGHT="#D8E0E7"
GREY="#62798A"
W=540
H=177


def figures(metrics,root,lang):
    global C
    cn=lang=="zh"
    if cn and "CN" not in pdfmetrics.getRegisteredFontNames():
        pdfmetrics.registerFont(TTFont("CN",os.getenv("FIGURE_CJK","/Library/Fonts/Arial Unicode.ttf")))
    def msg(en,zh):return zh if cn else en
    def label(x,y,s,size=12,color=INK,style="left",bold=False):
        font="CN" if any(ord(c)>255 for c in s) else ("Helvetica-Bold" if bold else "Helvetica")
        width=pdfmetrics.stringWidth(s,font,size)
        x-={"left":0,"right":width,"center":width/2}[style]
        if x<0 or x+width>W:raise ValueError((x,y,s))
        C.setFillColor(HexColor(color));C.setFont(font,size);C.drawString(x,y,s)
    def rule(a,b,d,e,color=LIGHT,w=.6):
        C.setStrokeColor(HexColor(color));C.setLineWidth(w);C.line(a,b,d,e)
    def box(x,y,w,h,color):
        C.setFillColor(HexColor(color));C.rect(x,y,w,h,stroke=0,fill=1)
    def start(name):
        global C
        C=canvas.Canvas(str(root/(name+".pdf")),pagesize=(W,H),invariant=1)
        C.setTitle(name)
    def finish(name):
        C.showPage();C.save()
        with pymupdf.open(root/(name+".pdf")) as doc:
            doc[0].get_pixmap(matrix=pymupdf.Matrix(3,3)).save(root/(name+".png"))
    start("loss")
    keys=(("yes",msg("Correct","归对"),TEAL),("abstain",msg("Abstained","配对后弃权"),AMBER),
          ("alignment_unknown",msg("Pair unknown","配对不确定"),GREY),("unobserved",msg("Unobserved","未观测"),LIGHT))
    for x,(_,t,color) in zip([10,122,243,399],keys):
        box(x,155,12,10,color);label(x+18,155,t)
    for j,(k,t) in enumerate([("codex","Codex"),("claude_code","Claude Code"),("all",msg("Pooled","合计"))]):
        c=metrics["field"][k]["arms"]["reread"]["counts"]
        y=115-j*42
        n=c["call_n"]
        label(8,y+4,t,12,bold=True)
        label(8,y-10,f"n = {n:,}",10,DIM)
        x=114
        for key,_,color in keys:
            dx=350*c["call_"+key]/n
            box(x,y-4,dx,18,color)
            x+=dx
        if abs(x-464)>1e-5:raise ValueError("unplotted claims")
        label(534,y,f'{c["call_yes"]/n:.1%}',14,TEAL,"right",True)
    for j in range(5):
        label(114+87.5*j,3,str(25*j)+"%",10,DIM,"center")
    finish("loss")
    start("ladder")
    for x,t in [(6,msg("Execution","执行方式")),(472,msg("L3 CPU / off","L3 CPU 比"))]:
        label(x,155,t,11,DIM)
    for i in range(5):label(149+68*i,155,"L"+str(i),12,INK,"center",True)
    for i,(k,title) in enumerate([("node24open01","Node 24"),("node26open02","Node 26"),("resident01",msg("Resident","常驻进程"))]):
        lv=metrics[k]["levels"]
        y=129-42*i
        label(6,y,title,13,bold=True)
        label(6,y-14,"n = "+str(lv["0"]["tally"]["opportunities"]),10,DIM)
        for j in range(5):
            x=149+68*j
            if str(j) not in lv:
                label(x,y,"N/A",11,DIM,"center")
                continue
            stats=lv[str(j)]["tally"]
            r=stats.get("correct",0)/stats["opportunities"]
            color=BLUE if j<3 else TEAL
            label(x,y,f"{r:.1%}",12,color,"center",True)
            box(x-26,y-12,52,5,LIGHT)
            if r:box(x-26,y-12,52*r,5,color)
        label(508,y,'%.2fx'%lv["3"]["ratios"]["cpu"],13,INK,"center",True)
    rule(5,22,533,22)
    label(5,5,msg("Same file / Node 24","同文件 / Node 24"),10,DIM)
    for j in range(5):label(149+68*j,5,str(metrics["node24open01"]["levels"][str(j)]["by_kind"]["same"].get("correct",0))+"/96",10,INK,"center")
    finish("ladder")
    start("budget")
    label(5,151,msg("Profile","采集档"),11,DIM)
    for x,t in [(84,msg("Key / 1 MiB","关键 / 1 MiB")),(236,msg("Ordinary / 64 MiB","普通 / 64 MiB")),(432,msg("Output / C0","输出 / C0"))]:
        label(x,151,t,11,DIM)
    for i,arm in enumerate(("C0","C1","C2","C3")):
        r=metrics["trial02"][arm]
        y=126-i*33
        label(6,y,arm,14,INK,"left",True)
        for x,w,q,t in [(84,115,metrics["trial02"][arm+"-tight"]["groups"]["critical"]["seen"],600),
                        (236,154,r["groups"]["ordinary"]["seen"],115200),
                        (432,100,r["counts"]["workspace_bytes"],metrics["trial02"]["C0"]["counts"]["workspace_bytes"])]:
            v=q/t
            label(x,y,(f"{q:,}" if t<=115200 else f"{v:.2%}"),12,INK)
            box(x,y-11,w,5,LIGHT)
            box(x,y-11,max(.25,w*v),5,TEAL if i in (1,2) else (AMBER if i==3 else GREY))
    label(6,2,msg("Denominators: 600 key and 115,200 ordinary operations. C3 aggregates repeats.",
                  "分母：600 次关键操作，115,200 次普通操作。C3 合并重复记录。"),10,DIM)
    finish("budget")
