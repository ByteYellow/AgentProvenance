"""Build both editions using Python, pandoc, ReportLab and Tectonic. One section per page."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

D=Path(__file__).resolve().parent
sys.path.insert(0,str(D))
import pypandoc
from figures import figures

HEAD=r"""
\documentclass[11pt,a4paper]{article}
\usepackage[margin=23mm,top=24mm,bottom=23mm,headheight=15pt,headsep=11pt,footskip=22pt]{geometry}
\usepackage{fontspec,graphicx,booktabs,amsmath,amssymb,xcolor,array,longtable,calc,fancyhdr}
\usepackage{hyperref}
%%CJK
\definecolor{ink}{HTML}{132F3A}
\definecolor{accent}{HTML}{006B65}
\definecolor{faint}{HTML}{496270}
\hypersetup{colorlinks=true,linkcolor=accent,citecolor=accent,urlcolor=accent,pdftitle={%%TITLE}}
\pagestyle{fancy}\fancyhf{}
\fancyhead[L]{\sffamily\bfseries\footnotesize\color{accent}BEYOND PROCESS TREES}
\fancyhead[R]{\sffamily\footnotesize\color{faint}SYSTEMS RESEARCH\quad / \quad ARM64}
\fancyfoot[L]{\sffamily\footnotesize\color{faint}AgentProvenance\quad / \quad 2026.12}
\fancyfoot[R]{\sffamily\bfseries\small\color{ink}\thepage}
\renewcommand{\headrulewidth}{.3pt}
\setlength{\parindent}{0pt}
\setlength{\parskip}{5.6pt plus 1pt}
\setlength{\emergencystretch}{3em}
\setlength{\LTpre}{3pt}
\setlength{\LTpost}{4pt}
\renewcommand{\arraystretch}{1.18}
\newcommand{\tightlist}{\setlength{\itemsep}{1pt}\setlength{\parskip}{1pt}}
\newcommand{\pandocbounded}[1]{#1}
\providecommand{\passthrough}[1]{#1}
\urlstyle{same}
\newcommand{\minor}[1]{\par\vspace{5pt}{\large\bfseries\sffamily\color{ink}#1}\par\nopagebreak}
\newcommand{\plot}[2]{\par\smallskip\noindent\includegraphics[width=\linewidth]{#1.pdf}\par\nopagebreak
{\small\color{faint}#2\par}\smallskip}
\newcommand{\major}[2]{\clearpage\pdfbookmark[1]{#2}{s#1}%
{\sffamily\bfseries\fontsize{20}{24}\selectfont\color{accent}#1\quad\color{ink}#2\par}\vspace{6pt}}
\begin{document}
\raggedbottom
"""
CJK=r"""\usepackage{xeCJK}
\setCJKmainfont[BoldFont=FandolSong-Bold.otf,ItalicFont=FandolKai-Regular.otf]{FandolSong-Regular.otf}
\setCJKsansfont[BoldFont=FandolHei-Bold.otf]{FandolHei-Regular.otf}
\setCJKmonofont{FandolFang-Regular.otf}
\linespread{1.24}"""


def pandoc(t):
    return pypandoc.convert_text(t,format="markdown-smart+tex_math_dollars+pipe_tables",to="latex",
                                extra_args=["--wrap=none","--syntax-highlighting=none"]).strip()


def compose(md,cn):
    title,body=md.split("\n",1)
    title=title.removeprefix("# ").strip()
    a,b=title.split("：" if cn else ": ",1)
    if not cn:
        b=b.replace(" of AI Agent",r" of\\AI Agent")
    pre=HEAD.replace("%%CJK",CJK if cn else r"\linespread{1.08}").replace("%%TITLE",title)
    pre+=r"\pdfbookmark[1]{"+title+r"}{title}"+"\n"
    pre+=r"{\fontsize{27}{33}\bfseries\sffamily\color{ink}\selectfont "+a+r"\par}\vspace{2pt}"+"\n"
    pre+=r"{\raggedright\fontsize{17}{21}\bfseries\sffamily\color{accent}\selectfont "+b+r"\par}\vspace{7pt}"+"\n"
    pre+=r"{\small\sffamily\color{faint}"+("AgentProvenance / 2026 年 12 月 9 日" if cn else "AgentProvenance   /   9 December 2026")+r"\par}\bigskip"+"\n"
    def whole(txt):
        # Keep actual references, equations and links in the Markdown source.
        s=pandoc(txt)
        s=re.sub(r"\\(?:subsubsection|subsection)\{([^}]*)\}\\label\{[^}]*\}",r"\\minor{\1}",s)
        return s.replace(r"\begin{longtable}",r"{\small\begin{longtable}").replace(r"\end{longtable}",r"\end{longtable}}")
    out=[pre]
    for part in re.split(r"(?m)^(## [^\n]+|!\[.*?\]\([a-z]+\.png\))\s*$",body):
        if part.startswith("## "):
            n,name=part[3:].split(" ",1)
            out.append(r"\major{"+n+"}{"+name+r"}")
        elif part.startswith("!["):
            cap,asset=part[2:].split("](")
            out.append(r"\plot{"+asset.split(".")[0]+"}{"+pandoc(cap)+"}")
        elif part.strip():
            out.append(whole(part))
    return "\n\n".join(out)+"\n\\end{document}\n"


def build(lang,out,metrics,compile_pdf):
    source=D/("paper-"+lang+".md")
    text=source.read_text()
    dst=out/lang
    dst.mkdir(parents=True,exist_ok=True)
    figures(metrics,dst,lang)
    base="beyond-process-trees-"+lang
    (dst/(base+".md")).write_text(text)
    tex=dst/(base+".tex")
    tex.write_text(compose(text,lang=="zh"))
    if compile_pdf:
        subprocess.run(["tectonic","--keep-logs",tex.name],cwd=dst,check=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("metrics",type=Path)
    p.add_argument("output",type=Path)
    p.add_argument("--language",choices=("en","zh","both"),default="both")
    p.add_argument("--tex-only",action="store_true")
    a=p.parse_args()
    data=json.loads(a.metrics.read_bytes())
    for language in (("en","zh") if a.language=="both" else (a.language,)):
        build(language,a.output,data,not a.tex_only)
