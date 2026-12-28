"""Desktop GUI. All controls invoke the same audited scanner engine."""
from __future__ import annotations
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog, font as tkfont
import queue, threading, json, time, os, sys, webbrowser
from pathlib import Path
from . import core, intel, monitor, background, updates, release_config, web, managed_engine, auto_updates, auto_update_page, login_startup, __version__
# Shared, high-contrast dark theme. Status colours are reserved for real state.
BG="#101116";SIDEBAR="#15171D";PANEL="#1A1D25";PANEL2="#292D38";TEXT="#F5F6F9";MUTED="#ACB4C4";RED="#D1294A";GREEN="#82D8B1";AMBER="#FFCA84";BORDER="#2C303A"
HERO="#232A37";HERO_BORDER="#343D4C";ACCENT_BG="#39252F"
FONT=("Segoe UI" if os.name=="nt" else "DejaVu Sans",10)
ASSETS=Path(__file__).parent/"assets"
STATUS={"detected":"Detected","review":"Review","incomplete":"Incomplete","errors":"Access error","skipped":"Skipped","hash_only":"Hash only","no_match":"No signature match"}
def format_bytes(n):
    for unit in ("B","KiB","MiB","GiB","TiB"):
        if n<1024 or unit=="TiB":return f"{n:.1f} {unit}"
        n/=1024

class GuardApp:
    def __init__(self,root):
        from .ui_poll import Poll
        self.root=root;root.title("ThreatIntercept Guard")
        # A smaller usable minimum; the page canvas handles shorter displays.
        width=max(860,min(1250,root.winfo_screenwidth()-80))
        height=max(580,min(830,root.winfo_screenheight()-100))
        root.geometry(f"{width}x{height}");root.minsize(860,580);root.configure(bg=BG)
        global FONT
        available=set(tkfont.families(root))
        preferred=("Segoe UI Variable","Segoe UI") if os.name=="nt" else ("Inter","Noto Sans","Ubuntu","Liberation Sans","DejaVu Sans")
        FONT=(next((name for name in preferred if name in available),FONT[0]),10)
        self.style=ttk.Style(root);self.style.theme_use("clam")
        self.style.configure(".",font=FONT,background=PANEL,foreground=TEXT)
        self.style.configure("TButton",padding=(13,9),background=PANEL2,foreground=TEXT,borderwidth=1,bordercolor=BORDER,lightcolor=PANEL2,darkcolor=PANEL2,focuscolor=MUTED)
        self.style.map("TButton",background=[("active","#39414C"),("disabled","#25282E")],foreground=[("disabled","#838B97")],bordercolor=[("focus",MUTED)])
        self.style.configure("Accent.TButton",background=RED,foreground="white",font=(FONT[0],10,"bold"),lightcolor=RED,darkcolor=RED,bordercolor=RED)
        self.style.map("Accent.TButton",background=[("disabled","#4A3038"),("active","#EB415E")],foreground=[("disabled","#A89BA2")],bordercolor=[("focus","#FFD1D8")])
        self.style.configure("Treeview",rowheight=38,background=PANEL,fieldbackground=PANEL,foreground=TEXT,borderwidth=0,bordercolor=PANEL)
        self.style.configure("Treeview.Heading",background=SIDEBAR,foreground=MUTED,padding=(10,10),font=(FONT[0],9,"bold"),borderwidth=0)
        self.style.map("Treeview",background=[("selected","#52313E")],foreground=[("selected","white")])
        self.style.configure("Horizontal.TProgressbar",background=RED,troughcolor=PANEL2,borderwidth=0,lightcolor=RED,darkcolor=RED,thickness=7)
        self.style.configure("TCheckbutton",background=PANEL,foreground=TEXT,padding=(1,3))
        self.style.map("TCheckbutton",background=[("active",PANEL)],foreground=[("disabled","#858C98"),("active",TEXT)])
        self.style.configure("TEntry",fieldbackground=BG,foreground=TEXT,insertcolor=TEXT,bordercolor=BORDER,lightcolor=BG,darkcolor=BG,padding=10)
        self.style.map("TEntry",bordercolor=[("focus",RED)])
        self.style.configure("Vertical.TScrollbar",background=PANEL2,troughcolor=BG,bordercolor=BG,arrowcolor=MUTED,lightcolor=PANEL2,darkcolor=PANEL2,arrowsize=10)
        self.style.configure("Horizontal.TScrollbar",background=PANEL2,troughcolor=BG,bordercolor=BG,arrowcolor=MUTED,lightcolor=PANEL2,darkcolor=PANEL2,arrowsize=10)
        self.setup_surfaces()
        self._bar_running=False;self._layout_job=None;self._resize_job=None;self._page_reset=False;self._building_page=False;self._stats_next=0.
        self.mode=tk.StringVar(value="quick");self.privacy=tk.BooleanVar(value=True);self.history_enabled=tk.BooleanVar(value=True)
        self.engine=core.Engine();self.engine_text=tk.StringVar(value="Checking local malware engine…");self.defender_text=tk.StringVar(value="Checking Windows Defender status…" if os.name=="nt" else "Windows Defender is Windows-only");self.state=tk.StringVar(value="Ready")
        self.progress_path=tk.StringVar(value="No active scan");self.counts=core.summary_counter();self.last_summary=None;self.findings={};self.selected_roots=[];self.log_limit=4000
        self.queue=queue.Queue(maxsize=256);self.cancel=threading.Event();self.worker=None;self.page=None;self.scan_running=False;self.update_running=False;self.closed=False;self.row_map={}
        self.nav={};self.release=None;self.install_request=None;self.staged_installer=None;self.update_status=tk.StringVar(value="Not checked yet");self.update_progress=tk.StringVar(value="");self.update_percent=tk.DoubleVar(value=0);self.last_action=tk.StringVar(value="No recent update");self.engine_available=False;self.defender_available=False;self.defender_busy=False;self.defender_next=0.;self.update_kind=""
        self.monitor_running=True;self.monitor_session=None;self.monitor_phase="unknown";self.monitor_next=0.;self.monitor_alert_poll=0.;self.monitor_roots=[];self.monitor_scope=tk.StringVar(value="device");self.monitor_policy=tk.StringVar(value="notify");self.monitor_review=tk.BooleanVar(value=False);self.monitor_native=tk.BooleanVar(value=True);self.monitor_processes=tk.BooleanVar(value=False);self.monitor_process_status=tk.StringVar(value="Background process observation off");self.monitor_status=tk.StringVar(value="Checking background protection…");self.monitor_detail=tk.StringVar(value="Whole-device scope selected. Turn on monitoring to begin.");self.monitor_notice=tk.StringVar(value="");self.monitor_alerts=[];self.monitor_events=0;self.monitor_health=None;self.monitor_started=0.
        self.web_loading=True;self.web_store=web.ListStore(Path.home()/".threatintercept-guard"/"web-domains.txt",load=False);self.web_proxy=None;self.web_busy=False;self.web_auto=tk.BooleanVar(value=False);self.web_next=0.;self.web_last_block=0;self.web_bell=0.;self.web_footer=tk.StringVar(value="Web DNS proxy off");self.web_status=tk.StringVar(value="Local DNS proxy off");self.web_ip=tk.StringVar();self.web_name=tk.StringVar()
        self._monitor_poll=Poll();self._metadata_poll=Poll();self._feed_load=Poll();self._metadata_next=0.;self.cached_history_summary=None;self.cached_intel_text="Checking local indicators…";self._last_observation=time.monotonic()
        self.intel_update_title=tk.StringVar(value="Checking local indicators…");self.intel_update_details=tk.StringVar(value="");self.reviewed_summary_text=tk.StringVar(value="Checking reviewed knowledge… · Local only; never auto-purge.")
        self._feed_load.request(self.web_store.load_cached)
        self.auto_update=auto_update_page.Controller(self)
        self.create_shell()
        self.refresh_background()
        self.show("Overview")
        root.protocol("WM_DELETE_WINDOW",self.on_close)
        root.after(100,self.drain)
        self.probe_engine()
        if os.name=="nt":self.refresh_defender_status()
    def refresh_defender_status(self):
        if os.name!="nt" or self.closed or self.defender_busy:return
        self.defender_busy=True;self.defender_next=time.monotonic()+120
        self.defender_text.set("Microsoft Defender · checking current status… Guard does not replace Defender.")
        def read_status():
            status=core.defender_status()
            if not self.closed:self.queue.put(("defender_status",status))
        threading.Thread(target=read_status,daemon=True).start()
    def setup_surfaces(self):
        # Load pre-generated antialiased 9-slice artwork. This removes
        # >300,000 Python pixel samples from every application launch.
        self._surface_images={}
        # Win32 redraws separate native child windows while ttk's transparent
        # stretched image elements can paint stale surfaces on page switches.
        # Keep the identical controls and colour hierarchy with opaque native
        # elements, rather than compositing transparent nine-slices on Windows.
        if os.name=="nt":
            self.setup_opaque_surfaces()
            return
        def image(name):
            if name not in self._surface_images:
                self._surface_images[name]=tk.PhotoImage(master=self.root,file=ASSETS/"ui"/(name+".png"))
            return self._surface_images[name]
        def button_style(style,normal,active,pressed,disabled,focus,fg=TEXT,radius=8,padding=(9,3),bold=False,anchor="center",back=PANEL):
            name="Guard."+style.replace(".","_")+".border"
            states=(("disabled",image(disabled)),("focus",image(focus)),("pressed",image(pressed)),("active",image(active)))
            self.style.element_create(name,"image",image(normal),*states,border=radius+1,sticky="nsew")
            self.style.layout(style,[(name,{"sticky":"nsew","children":[("Button.padding",{"sticky":"nsew","children":[("Button.label",{"sticky":"nsew"})]})]})])
            self.style.configure(style,background=back,foreground=fg,width=0,padding=padding,font=(FONT[0],10,"bold" if bold else "normal"),anchor=anchor)
            # Transparent rounded corners must take the containing surface's
            # colour, not the old rectangular button background on hover.
            self.style.map(style,foreground=[("disabled","#858A96"),("!disabled",fg)],background=[("disabled",back),("active",back),("!active",back)])
        button_style("TButton","secondary","secondary-hot","secondary-down","secondary-off","secondary-focus")
        button_style("Accent.TButton","primary","primary-hot","primary-down","primary-off","primary-focus",fg="#FFFFFF",bold=True)
        button_style("Hero.TButton","secondary","secondary-hot","secondary-down","secondary-off","secondary-focus",back=HERO)
        button_style("HeroAccent.TButton","primary","primary-hot","primary-down","primary-off","primary-focus",fg="#FFFFFF",bold=True,back=HERO)
        button_style("Rail.TButton","rail","rail-hot","rail-hot","rail","rail-focus",fg=MUTED,radius=10,padding=(4,3),anchor="center",back=SIDEBAR)
        button_style("Selected.Rail.TButton","rail-selected","rail-selected-hot","rail-selected-hot","rail-selected","rail-selected-focus",radius=10,padding=(4,3),bold=True,back=SIDEBAR)
        # A single clean tab row, with its active underline drawn by a
        # real frame. Native focus semantics remain in the ttk widget.
        for style,foreground in (("Nav.TButton",MUTED),("Selected.Nav.TButton",TEXT)):
            self.style.layout(style,[("Button.focus",{"sticky":"nsew","children":[("Button.padding",{"sticky":"nsew","children":[("Button.label",{"sticky":"nsew"})]})]})])
            self.style.configure(style,background=BG,foreground=foreground,width=0,padding=(14,7),font=(FONT[0],10,"bold" if style.startswith("Selected") else "normal"),focuscolor="#B2BDD0")
            self.style.map(style,foreground=[("active",TEXT),("disabled","#858A96"),("!active",foreground)])
        for style,asset in (("Surface.TFrame","surface"),("Hero.TFrame","hero")):
            name="Guard."+style.replace(".","_")+".surface"
            self.style.element_create(name,"image",image(asset),border=16,sticky="nsew")
            self.style.layout(style,[(name,{"sticky":"nsew"})])
            self.style.configure(style,background=BG)
    def setup_opaque_surfaces(self):
        layout=self.style.layout("TButton")
        for name,base,fg,active,pressed,back,pad,bold in (
            ("TButton",PANEL2,TEXT,"#39414C","#333B47",PANEL,(12,8),False),
            ("Accent.TButton",RED,"#FFFFFF","#EB415E","#AC213C",PANEL,(12,8),True),
            ("Hero.TButton",PANEL2,TEXT,"#39414C","#333B47",HERO,(12,8),False),
            ("HeroAccent.TButton",RED,"#FFFFFF","#EB415E","#AC213C",HERO,(12,8),True),
            ("Rail.TButton",SIDEBAR,MUTED,"#252932","#292E37",SIDEBAR,(4,4),False),
            ("Selected.Rail.TButton",ACCENT_BG,TEXT,"#49313C","#432A36",SIDEBAR,(4,4),True),
            ("Nav.TButton",BG,MUTED,"#242832","#2C303A",BG,(14,7),False),
            ("Selected.Nav.TButton",PANEL,TEXT,"#242832","#2C303A",BG,(14,7),True),
        ):
            self.style.layout(name,layout)
            self.style.configure(name,background=base,foreground=fg,width=0,padding=pad,
                font=(FONT[0],10,"bold" if bold else "normal"),anchor="center",relief="flat",
                borderwidth=1,bordercolor=base,lightcolor=base,darkcolor=base,focuscolor=MUTED)
            self.style.map(name,background=[("disabled",back),("pressed",pressed),("active",active)],
                foreground=[("disabled","#858A96"),("!disabled",fg)],
                bordercolor=[("focus",MUTED),("active",active),("!active",base)],
                lightcolor=[("active",active),("!active",base)],
                darkcolor=[("active",active),("!active",base)])
        native_frame=self.style.layout("TFrame")
        for name,fill,border in (("Surface.TFrame",PANEL,BORDER),("Hero.TFrame",HERO,HERO_BORDER)):
            self.style.layout(name,native_frame)
            self.style.configure(name,background=fill,relief="flat",borderwidth=1,bordercolor=border,lightcolor=fill,darkcolor=fill)
    def surface(self,parent,hero=False,padx=22,pady=18):
        outer=ttk.Frame(parent,style="Hero.TFrame" if hero else "Surface.TFrame")
        outer.pack(fill="x",pady=(0,12))
        inner=self.frame(outer,HERO if hero else PANEL)
        inner.pack(fill="x",expand=True,padx=padx,pady=pady)
        # Async page helpers may create new content after show() returns.
        self._wrap_dirty=True
        if hasattr(self,"body"):self.schedule_layout()
        return inner
    def label(self,parent,text="",size=10,fg=TEXT,bg=PANEL,bold=False,**kw):
        return tk.Label(parent,text=text,font=(FONT[0],size,"bold" if bold else "normal"),fg=fg,bg=bg,anchor="w",**kw)
    def frame(self,parent,bg=PANEL,**kw):return tk.Frame(parent,bg=bg,**kw)
    def nav_icon(self,name,color):
        """Draw compact crisp monochrome icons with no external font/dependency."""
        lines={
            "Overview":[[(2,9),(9,2),(16,9)],[(4,8),(4,16),(14,16),(14,8)],[(7,16),(7,12),(11,12),(11,16)]],
            "Monitor":[[(9,1),(16,4),(16,9),(14,13),(9,17),(4,13),(2,9),(2,4),(9,1)],[(5,9),(8,12),(13,6)]],
            "Scan":[[(6,2),(2,2),(2,6)],[(12,2),(16,2),(16,6)],[(2,12),(2,16),(6,16)],[(16,12),(16,16),(12,16)],[(4,9),(14,9)]],
            "Results":[[(9,2),(16,15),(2,15),(9,2)],[(9,7),(9,10)],[(9,12),(9,13)]],
            "Quarantine":[[(2,5),(16,5),(16,16),(2,16),(2,5)],[(1,2),(17,2),(17,5),(1,5),(1,2)],[(7,9),(11,9)]],
            "Web":[[(9,1),(14,3),(17,9),(14,15),(9,17),(4,15),(1,9),(4,3),(9,1)],[(9,1),(6,5),(6,13),(9,17)],[(9,1),(12,5),(12,13),(9,17)],[(2,9),(16,9)]],
            "Link":[[(8,5),(11,2),(15,2),(16,4),(16,7),(12,11)],[(6,7),(2,11),(2,14),(4,16),(7,16),(10,13)],[(6,12),(12,6)]],
            "Health":[[(3,9),(6,9),(8,4),(10,13),(12,9),(16,9)],[(3,3),(16,3),(16,16),(3,16),(3,3)]],
            "Processes":[[(2,9),(5,9),(7,4),(10,14),(12,9),(17,9)]],
            "Breach":[[(6,2),(11,2),(14,5),(14,9),(11,12),(6,12),(3,9),(3,5),(6,2)],[(11,12),(16,17)],[(6,6),(10,6)],[(6,9),(10,9)]],
            "Privacy":[[(2,7),(16,7),(16,16),(2,16),(2,7)],[(5,7),(5,4),(7,2),(11,2),(13,4),(13,7)],[(9,10),(9,13)]],
            "Updates":[[(14,5),(10,2),(5,3),(2,7)],[(14,1),(14,5),(10,5)],[(4,13),(8,16),(13,15),(16,11)],[(4,17),(4,13),(8,13)]],
            "History":[[(9,1),(14,3),(17,9),(14,15),(9,17),(4,15),(1,9),(4,3),(9,1)],[(9,4),(9,9),(13,11)]],
            "Settings":[[(2,4),(16,4)],[(2,9),(16,9)],[(2,14),(16,14)],[(6,2),(6,6)],[(12,7),(12,11)],[(8,12),(8,16)]],
        }
        cache=getattr(self,"_icon_cache",None)
        if cache is None:cache={};self._icon_cache=cache
        key=(name,color)
        if key in cache:return cache[key]
        from .ui_artwork import icon_png
        points=set()
        for stroke in lines[name]:
            for (x,y),(xx,yy) in zip(stroke,stroke[1:]):
                n=max(abs(xx-x),abs(yy-y),1)
                for i in range(n+1):
                    points.add((round(x+(xx-x)*i/n),round(y+(yy-y)*i/n)))
        # One small transparent PNG; no per-pixel Tcl calls.
        icon=tk.PhotoImage(master=self.root,data=icon_png(points,color))
        cache[key]=icon
        return icon
    def create_shell(self):
        # A compact application bar, five permanent navigation destinations,
        # and a context tab row. No scrolling sidebar or nested menu canvas.
        # All controls are native ttk widgets and use their normal focus path.
        bar=self.frame(self.root,SIDEBAR);bar.pack(fill="x")
        brand=self.frame(bar,SIDEBAR);brand.pack(side="left",padx=20,pady=(11,11))
        try:
            self.icon=tk.PhotoImage(file=ASSETS/"guard-icon.png")
            factor=max(1,self.icon.width()//32);self.small_icon=self.icon.subsample(factor)
            tk.Label(brand,image=self.small_icon,bg=SIDEBAR).pack(side="left",padx=(0,8))
            self.root.iconphoto(True,self.icon)
            if os.name=="nt" and (ASSETS/"guard.ico").exists():self.root.iconbitmap(str(ASSETS/"guard.ico"))
        except (tk.TclError,OSError):pass
        self.label(brand,"ThreatIntercept",13,TEXT,SIDEBAR,True).pack(side="left")
        self.label(brand,"GUARD",10,"#F2849A",SIDEBAR,True).pack(side="left",padx=(6,0))
        meta=self.frame(bar,SIDEBAR);meta.pack(side="right",padx=20,pady=8)
        self.label(meta,f"v{__version__}",9,MUTED,SIDEBAR).pack(side="right",padx=(15,0))
        self.status_chip=tk.Label(meta,textvariable=self.state,bg=SIDEBAR,fg=TEXT,font=(FONT[0],9,"bold"),wraplength=230,justify="right",anchor="e")
        self.status_chip.pack(side="right")
        self.frame(self.root,BORDER,height=1).pack(fill="x")
        workspace=self.frame(self.root,BG);workspace.pack(fill="both",expand=True)
        self.sidebar=self.frame(workspace,SIDEBAR,width=128);self.sidebar.pack(side="left",fill="y");self.sidebar.pack_propagate(False)
        self.groups={
            "Overview":("Overview",),
            "Protection":("Monitor","Scan","Processes","Health"),
            "Threats":("Results","Quarantine","Intelligence","History"),
            "Privacy":("Web","Link","Breach","Privacy"),
            "System":("Updates","Settings"),
        }
        self.group_for={page:group for group,pages in self.groups.items() for page in pages}
        self.group_last={group:pages[0] for group,pages in self.groups.items()}
        self.current_group=None;self.rail={}
        rail_icons={"Overview":"Overview","Protection":"Monitor","Threats":"Results","Privacy":"Privacy","System":"Settings"}
        self.rail_images={}
        for group in self.groups:
            icon=self.nav_icon(rail_icons[group],MUTED)
            selected=self.nav_icon(rail_icons[group],"#FFD6DE")
            self.rail_images[group]=(icon,selected)
            b=ttk.Button(self.sidebar,text=group,image=icon,compound="top",style="Rail.TButton",command=lambda g=group:self.navigate(self.group_last[g]),cursor="hand2")
            b.pack(fill="x",padx=9,pady=(8,0));self.rail[group]=b
        foot=self.frame(self.sidebar,SIDEBAR);foot.pack(side="bottom",fill="x",padx=9,pady=14)
        self.frame(foot,BORDER,height=1).pack(fill="x",padx=4,pady=(0,9))
        self.label(foot,"LOCAL FIRST",7,MUTED,SIDEBAR,True).pack(anchor="center")
        self.frame(workspace,BORDER,width=1).pack(side="left",fill="y")
        self.main=self.frame(workspace,BG);self.main.pack(side="left",fill="both",expand=True)

        # Keep the name nav_canvas for existing page visibility smoke tests,
        # but use a plain native frame rather than another scrolling canvas.
        self.nav_canvas=self.frame(self.main,BG);self.nav_canvas.pack(fill="x",padx=24,pady=(6,0))
        self.nav_content=self.frame(self.nav_canvas,BG);self.nav_content.pack(fill="x")
        self.nav_rows={};self.nav_marks={};self.nav_images={}
        tabnames={"Overview":"Security centre","Monitor":"Live protection","Scan":"Scan","Processes":"Processes","Health":"Device health","Results":"Findings","Quarantine":"Quarantine","Intelligence":"Intelligence","History":"Activity","Web":"Web","Link":"Check link","Breach":"Breach check","Privacy":"Privacy","Updates":"Updates","Settings":"Preferences"}
        for page in self.group_for:
            row=self.frame(self.nav_content,BG)
            b=ttk.Button(row,text=tabnames[page],style="Nav.TButton",command=lambda t=page:self.navigate(t),cursor="hand2")
            b.pack(fill="x",expand=True);self.nav[page]=b
            mark=self.frame(row,BG,height=2);mark.pack(fill="x")
            self.nav_rows[page]=row;self.nav_marks[page]=mark
        self.frame(self.main,BORDER,height=1).pack(fill="x",padx=24)

        self.top=self.frame(self.main,BG);self.top.pack(fill="x",padx=26,pady=(15,12))
        titlecol=self.frame(self.top,BG);titlecol.pack(side="left",fill="x",expand=True)
        self.eyebrow=self.label(titlecol,"SECURITY",8,MUTED,BG,True);self.eyebrow.pack(anchor="w")
        self.header=self.label(titlecol,"",24,TEXT,BG,True);self.header.pack(anchor="w",pady=(2,0))
        self.footer=self.frame(self.main,SIDEBAR);self.footer.pack(side="bottom",fill="x")
        self.footer_engine=self.label(self.footer,"Local inspection · No device files uploaded",9,MUTED,SIDEBAR)
        self.footer_engine.pack(side="left",padx=18,pady=7)
        self.footer_web=self.label(self.footer,"Guard does not replace OS protection",9,MUTED,SIDEBAR)
        self.footer_web.pack(side="right",padx=18,pady=7)
        viewport=self.frame(self.main,BG);viewport.pack(fill="both",expand=True,padx=(26,13),pady=(0,7))
        self.canvas=tk.Canvas(viewport,bg=BG,highlightthickness=0,bd=0,takefocus=1)
        self.scroll=ttk.Scrollbar(viewport,orient="vertical",command=self.canvas.yview)
        self.scroll.pack(side="right",fill="y",padx=(8,0));self.canvas.pack(side="left",fill="both",expand=True)
        self.canvas.configure(yscrollcommand=self.scroll.set)
        self.body=self.frame(self.canvas,BG)
        self.body_window=self.canvas.create_window((0,0),window=self.body,anchor="nw")
        self._layout_width=0;self._last_scrollregion=None;self._wrap_dirty=True
        self._wrap_widgets=[];self._wrap_budget=0;self._layout_passes=0
        self.body.bind("<Configure>",self.schedule_layout)
        self.canvas.bind("<Configure>",self.schedule_layout)
        self.canvas.bind("<Prior>",lambda _e:self.canvas.yview_scroll(-1,"pages"))
        self.canvas.bind("<Next>",lambda _e:self.canvas.yview_scroll(1,"pages"))
        self.root.bind_all("<MouseWheel>",self.wheel,add="+")
        self.root.bind_all("<Button-4>",self.wheel,add="+")
        self.root.bind_all("<Button-5>",self.wheel,add="+")
        self.root.bind_all("<FocusIn>",self.reveal_focus,add="+")
    def navigate(self,page):
        # Clicking an already-selected tab should not destroy/rebuild it.
        # Internal show() refreshes remain available to operation handlers.
        if self.page!=page:self.show(page)
    def wheel(self,event):
        w=event.widget
        while w is not None and w!=self.root:
            if isinstance(w,(ttk.Treeview,tk.Text,ttk.Scrollbar)):return
            if w==self.canvas:
                n=-1 if getattr(event,"num",0)==4 or getattr(event,"delta",0)>0 else 1
                self.canvas.yview_scroll(n*3,"units");return "break"
            w=getattr(w,"master",None)
    def reveal_focus(self,event):
        w=event.widget
        if w==self.canvas or not isinstance(w,(tk.Button,ttk.Button,ttk.Entry,ttk.Checkbutton,tk.Radiobutton,ttk.Treeview,tk.Text)):return
        child=w
        while child is not None and child!=self.body:child=getattr(child,"master",None)
        if child is None or not child.winfo_ismapped():return
        self.root.after_idle(lambda:self._reveal(w,child,self.canvas))
    def _reveal(self,w,content,canvas):
        if not w.winfo_exists():return
        top=w.winfo_rooty()-content.winfo_rooty()
        low=canvas.canvasy(0);high=low+canvas.winfo_height()
        extent=max(content.winfo_height(),1)
        if top<low:canvas.yview_moveto(max(0,(top-8)/extent))
        elif top+w.winfo_height()>high:canvas.yview_moveto(max(0,(top+w.winfo_height()+8-canvas.winfo_height())/extent))
    def schedule_layout(self,_event=None):
        # Geometry events coalesce. No unconditional Canvas writes and no
        # recursive widget-tree walk on ongoing scan/monitor text changes.
        if not self._building_page and self._layout_job is None:self._layout_job=self.root.after_idle(self.layout_page)
    def layout_page(self):
        self._layout_job=None
        if self.closed or not self.body.winfo_exists():return
        self._layout_passes+=1
        width=max(1,self.canvas.winfo_width());height=max(1,self.canvas.winfo_height())
        old_view=self.canvas.yview()
        at_bottom=old_view[0]>0 and old_view[1]>=.999
        at_top=old_view[0]<=.001
        if width!=self._layout_width:
            self._layout_width=width
            self.canvas.itemconfigure(self.body_window,width=width,height=0)
            self._wrap_budget=max(self._wrap_budget,2)
        if self._wrap_dirty:
            self._wrap_dirty=False;self._wrap_widgets=[]
            def collect(widget):
                if isinstance(widget,tk.Label):
                    try:
                        wrap=int(widget.cget("wraplength"))
                        if wrap>0:
                            if not hasattr(widget,"_original_wrap"):widget._original_wrap=wrap
                            self._wrap_widgets.append(widget)
                    except (ValueError,tk.TclError):pass
                for child in widget.winfo_children():collect(child)
            collect(self.body)
            self._wrap_budget=max(self._wrap_budget,2)
        if self._wrap_budget:
            self._wrap_budget-=1
            for widget in self._wrap_widgets:
                try:
                    if not widget.winfo_exists():continue
                    parent_width=widget.master.winfo_width()
                    if parent_width<=50:continue
                    cap=min(widget._original_wrap,max(75,parent_width-16),max(75,width-30))
                    if int(widget.cget("wraplength"))!=cap:widget.configure(wraplength=cap)
                except (ValueError,tk.TclError):pass
            if self._wrap_budget:self.schedule_layout()
        bbox=self.canvas.bbox(self.body_window)
        content_height=(bbox[3]-bbox[1]) if bbox else 0
        extent=max(height,content_height,self.body.winfo_reqheight())
        region=(0,0,width,extent)
        changed=region!=self._last_scrollregion
        if changed:
            self._last_scrollregion=region;self.canvas.configure(scrollregion=region)
        if self._page_reset or (changed and at_top):
            self.canvas.yview_moveto(0);self._page_reset=False
        elif changed and at_bottom:self.canvas.yview_moveto(1)
    def show(self,page):
        # Construct the new page while it is completely unmapped.  Win32
        # otherwise draws each new native child as the old children disappear,
        # briefly mixing the previous page, new panels and stale scrollbars.
        # Commit a single Canvas window-content swap only after construction.
        # Keep the prior page visible during construction; no update() pumping.
        previous=self.page;old_body=self.body
        new_body=self.frame(self.canvas,BG)
        self.body=new_body;self.page=page;self._building_page=True
        old_bar_running=self._bar_running
        self._bar_running=False
        try:
            getattr(self,"page_"+page.lower())()
        except BaseException:
            self.body=old_body;self.page=previous;self._bar_running=old_bar_running
            new_body.destroy()
            raise
        finally:
            self._building_page=False
        if self._layout_job is not None:
            self.root.after_cancel(self._layout_job);self._layout_job=None
        new_body.bind("<Configure>",self.schedule_layout)
        # Replacing the whole attached frame avoids a visible intermediate
        # page containing only some of the new controls.
        width=max(1,self.canvas.winfo_width())
        self.canvas.itemconfigure(self.body_window,window=new_body,width=width,height=0)
        old_body.destroy()
        self._layout_width=width
        group=self.group_for[page];self.group_last[group]=page
        self.header.configure(text={"Overview":"Security centre","Web":"Web protection","Link":"Link checker","Breach":"Breach check","Processes":"Process activity","Health":"Device health","Monitor":"Live protection","Scan":"Scan centre","Results":"Threat findings","Intelligence":"Threat intelligence","History":"Activity","Settings":"Preferences"}.get(page,page))
        self.eyebrow.configure(text=group.upper())
        if self.current_group!=group:
            if self.current_group is not None:
                for i,item in enumerate(self.groups[self.current_group]):
                    self.nav_rows[item].grid_forget();self.nav_content.grid_columnconfigure(i,weight=0)
                old=self.current_group
                self.rail[old].configure(style="Rail.TButton",image=self.rail_images[old][0])
            self.current_group=group
            self.rail[group].configure(style="Selected.Rail.TButton",image=self.rail_images[group][1])
            for i,item in enumerate(self.groups[group]):
                self.nav_content.grid_columnconfigure(i,weight=0,uniform="")
                self.nav_rows[item].grid(row=0,column=i,sticky="nsew",padx=(0,9))
        if previous in self.nav and previous!=page:
            self.nav[previous].configure(style="Nav.TButton");self.nav_marks[previous].configure(bg=BG)
        self.nav[page].configure(style="Selected.Nav.TButton");self.nav_marks[page].configure(bg=RED)
        self._wrap_dirty=True;self._page_reset=True
        self.canvas.yview_moveto(0)
        self.schedule_layout()
    def card(self,title,subtitle=None,parent=None):
        inner=self.surface(parent or self.body)
        self.label(inner,title,14,TEXT,PANEL,True).pack(anchor="w")
        if subtitle:self.label(inner,subtitle,10,MUTED,PANEL,False,wraplength=730,justify="left").pack(anchor="w",pady=(6,0))
        return inner
    def table_frame(self,parent,columns,height=8,selectmode="browse",expand=True):
        """Every data grid has both native scrollbars and room for long evidence."""
        outer=self.frame(parent,PANEL);outer.pack(fill="both",expand=expand,pady=(0,5))
        table=ttk.Treeview(outer,columns=columns,show="headings",height=height,selectmode=selectmode)
        vertical=ttk.Scrollbar(outer,orient="vertical",command=table.yview)
        horizontal=ttk.Scrollbar(outer,orient="horizontal",command=table.xview)
        vertical.pack(side="right",fill="y");horizontal.pack(side="bottom",fill="x");table.pack(side="left",fill="both",expand=True)
        table.configure(yscrollcommand=vertical.set,xscrollcommand=horizontal.set)
        return table
    def page_health(self):
        from . import posture_page
        posture_page.show(self)
    def page_processes(self):
        from . import process_page
        process_page.show(self)
    def page_breach(self):
        from . import breach_page
        breach_page.page(self)
    def page_link(self):
        c=self.card("Inspect a suspicious link","Paste a website address. Guard checks the real destination against your local warning list and identifies caution signals without opening the website.")
        value=self.link_input=tk.StringVar()
        entry=ttk.Entry(c,textvariable=value,width=72);entry.pack(fill="x",pady=(14,8))
        result=self.link_result=tk.StringVar(value="Enter an HTTP(S) link or hostname.")
        def inspect():
            try:result.set(web.inspect_link(value.get(),self.web_store))
            except ValueError as e:result.set(str(e))
        self.link_check_button=ttk.Button(c,text="Check link without visiting",style="Accent.TButton",command=inspect);self.link_check_button.pack(anchor="w",pady=(0,12))
        entry.bind("<Return>",lambda _e:inspect())
        self.label(c,textvariable=result,wraplength=730,justify="left").pack(anchor="w",fill="x",pady=8)
        self.label(c,"A warning is not proof of malicious activity. A no-match result is not proof of safety.",9,MUTED,wraplength=730,justify="left").pack(anchor="w",pady=(8,0))
        c=self.card("Threat intelligence","Refresh the existing CERT Polska list on the Web protection page. The checker works offline with its last validated list.")
        ttk.Button(c,text="Open web protection",command=lambda:self.show("Web")).pack(anchor="w",pady=8)
        entry.focus_set()
    def page_web(self):
        c=self.card("Browser Guard","Live website and resource blocking in supported browsers, using a local malicious-domain list. Enable protection in the extension itself.")
        ttk.Button(c,text="Get Firefox / Chrome Browser Guard",command=lambda:webbrowser.open(web.RELEASE)).pack(anchor="w",pady=8)
        self.label(c,"Firefox: install the signed XPI. Chrome: unpack and load the extension in Developer mode.").pack(anchor="w")
        c=self.card("Local DNS protection","Optional DNS-over-TLS proxy for compatible local DNS clients. It never changes system DNS, intercepts TLS, or replaces an existing VPN. Apps using other resolvers or encrypted DNS directly bypass this proxy.")
        self.label(c,"Feed: CERT Polska Warning List").pack(anchor="w",pady=6)
        self.web_label=self.label(c,"",wraplength=725,justify="left");self.web_label.pack(anchor="w")
        ttk.Button(c,text="Refresh threat list",command=self.refresh_web_feed).pack(anchor="w",pady=6)
        ttk.Checkbutton(c,text="Refresh automatically while Guard is open",variable=self.web_auto,command=self.toggle_web_auto).pack(anchor="w",pady=4)
        self.label(c,"Existing DNS-over-TLS resolver IP (IPv4 or IPv6)").pack(anchor="w")
        ttk.Entry(c,textvariable=self.web_ip,width=46).pack(anchor="w",pady=3)
        self.label(c,"Resolver TLS hostname (must match its certificate)").pack(anchor="w")
        ttk.Entry(c,textvariable=self.web_name,width=46).pack(anchor="w",pady=3)
        controls=self.frame(c);controls.pack(anchor="w",pady=8)
        ttk.Button(controls,text="Start loopback DNS proxy",command=self.start_web).pack(side="left",padx=(0,8))
        ttk.Button(controls,text="Stop proxy",command=self.stop_web).pack(side="left")
        self.label(c,textvariable=self.web_status,wraplength=730,justify="left").pack(anchor="w")
        self.refresh_web_status()
    def toggle_web_auto(self):
        if self.web_auto.get():
            self.web_next=time.monotonic()
            self.web_status.set("Automatic refresh enabled while Guard remains open.")
        else:self.web_status.set("Automatic refresh off.")
    def refresh_web_feed(self):
        if self.web_busy:return
        if self.web_loading:self.web_status.set("Loading the existing warning list; try again shortly.");return
        self.web_busy=True;self.web_next=time.monotonic()+86400;self.web_status.set("Fetching and validating feed over HTTPS…")
        def run():
            try:result=f"Validated {self.web_store.update():,} domains."
            except Exception as e:result=f"Update failed; previous list retained: {e}"
            self.queue.put(("web_feed",result))
        threading.Thread(target=run,daemon=True).start()
    def start_web(self):
        if self.web_proxy:return
        if self.web_loading:self.web_status.set("Wait until the existing warning list has loaded.");return
        if not messagebox.askyesno("Start DNS proxy","Only DNS queries explicitly sent to this loopback proxy will be filtered. Allowed DNS requests go to the entered resolver using authenticated TLS, never plaintext. No system settings will change. Continue?"):return
        try:
            self.web_proxy=web.Proxy(web.Resolver(self.web_store,self.web_ip.get(),self.web_name.get()));self.web_last_block=0
            self.web_status.set("Listening on 127.0.0.1:5354 (UDP/TCP). Configure compatible client explicitly.")
        except Exception as e:self.web_status.set(f"Proxy not started: {e}")
    def stop_web(self):
        if self.web_proxy:
            if not messagebox.askyesno("Stop local DNS proxy","Have you reconfigured every DNS client that uses Guard’s loopback proxy? Stop only after changing those clients to a working resolver.",parent=self.root):return
            self.web_proxy.close();self.web_proxy=None
        self.web_status.set("Local DNS proxy off")
    def refresh_web_status(self):
        if self.web_auto.get() and not self.web_loading and not self.web_busy and not self.update_running and not self.install_request and not self.staged_installer and time.monotonic()>=self.web_next:self.refresh_web_feed()
        if self.web_proxy:
            r=self.web_proxy.resolver
            footer=f"Web DNS: {r.blocked:,} blocked • "+("current list" if self.web_store.ready() else "LIST STALE")
            if self.web_footer.get()!=footer:self.web_footer.set(footer)
            if r.blocked>self.web_last_block:
                self.web_last_block=r.blocked
                if time.monotonic()-self.web_bell>10:
                    self.web_bell=time.monotonic()
                    try:self.root.bell()
                    except tk.TclError:pass
        else:
            if self.web_footer.get()!="Web DNS proxy off":self.web_footer.set("Web DNS proxy off")
        if self.page!="Web" or not hasattr(self,"web_label") or not self.web_label.winfo_exists():return
        if self.web_loading:
            if self.web_label.cget("text")!="Loading local warning list…":self.web_label.configure(text="Loading local warning list…")
            return
        state=f"{len(self.web_store.domains):,} domains • "+("current list" if self.web_store.ready() else "missing or stale list; refresh required (last validated list retained)")
        if self.web_proxy:
            r=self.web_proxy.resolver
            state+=f" • {r.blocked:,} blocked / {r.forwarded:,} forwarded / {r.errors:,} errors"
            if not self.web_store.ready():state+=" • list stale: using last validated list"
        if self.web_label.cget("text")!=state:self.web_label.configure(text=state)
    def page_overview(self):
        # A compact home dashboard with separate work areas instead of
        # five long stacked cards. Every value is local evidence/state.
        hero_bg=HERO
        hero=self.surface(self.body,hero=True,padx=21,pady=14)
        hero.grid_columnconfigure(1,weight=1)
        icon_area=self.frame(hero,hero_bg);icon_area.grid(row=0,column=0,sticky="nw",padx=(0,12))
        self.overview_shield=tk.Canvas(icon_area,width=116,height=116,bg=hero_bg,highlightthickness=0)
        self.overview_shield.pack()
        text=self.frame(hero,hero_bg);text.grid(row=0,column=1,sticky="nsew")
        self.label(text,"DEVICE PROTECTION",9,MUTED,hero_bg,True).pack(anchor="w")
        self.overview_head=self.label(text,"",26,AMBER,hero_bg,True,wraplength=550,justify="left");self.overview_head.pack(anchor="w",pady=(4,4))
        self.overview_sub=self.label(text,"",10,MUTED,hero_bg,wraplength=550,justify="left");self.overview_sub.pack(anchor="w",pady=(0,8))
        actions=self.frame(text,hero_bg);actions.pack(anchor="w")
        self.overview_manage_button=ttk.Button(actions,text="Manage protection",style="HeroAccent.TButton",command=lambda:self.navigate("Monitor"))
        self.overview_manage_button.pack(side="left",padx=(0,8))
        self.overview_quick_button=ttk.Button(actions,text="Quick scan",style="Hero.TButton",command=lambda:self.start("quick"))
        self.overview_quick_button.pack(side="left")
        self.overview_paint=None;self.overview_paint_state=None

        # Two independent work areas remain visible at ordinary laptop
        # resolutions. At compact widths, each child reflows text naturally.
        workspace=self.frame(self.body,BG);workspace.pack(fill="x")
        workspace.grid_columnconfigure(0,weight=3,uniform="overview")
        workspace.grid_columnconfigure(1,weight=2,uniform="overview")
        left=self.frame(workspace,BG);left.grid(row=0,column=0,sticky="nsew",padx=(0,6))
        right=self.frame(workspace,BG);right.grid(row=0,column=1,sticky="nsew",padx=(6,0))
        c=self.surface(left,padx=17,pady=12)
        self.label(c,"Protection layers",15,TEXT,PANEL,True).pack(anchor="w",pady=(0,6))
        self.label(c,"Manage each source of protection independently.",9,MUTED,PANEL,wraplength=420,justify="left").pack(anchor="w",pady=(0,6))
        self.overview_incidents=tk.StringVar(value=f"{len(self.monitor_alerts):,} retained monitoring alerts")
        self.overview_feed=tk.StringVar(value=getattr(self,"cached_intel_text","Checking local indicators…"))
        def layer(title,variable,destination,first=False):
            if not first:self.frame(c,BORDER,height=1).pack(fill="x",pady=(3,3))
            row=self.frame(c);row.pack(fill="x",pady=(3,3))
            row.grid_columnconfigure(0,weight=1)
            textcol=self.frame(row);textcol.grid(row=0,column=0,sticky="nsew")
            self.label(textcol,title,11,TEXT,PANEL,True).pack(anchor="w")
            self.label(textcol,textvariable=variable,size=9,fg=MUTED,wraplength=330,justify="left").pack(anchor="w",pady=(3,0))
            ttk.Button(row,text="Open",width=0,command=lambda:self.navigate(destination)).grid(row=0,column=1,sticky="e",padx=(8,0))
        layer("Live device protection",self.monitor_status,"Monitor",True)
        layer("Malware engine",self.engine_text,"Updates")
        layer("Web protection",self.web_footer,"Web")
        layer("Threat findings",self.overview_incidents,"Monitor")
        layer("Threat intelligence",self.overview_feed,"Intelligence")

        summary=self.last_summary or getattr(self,"cached_history_summary",None)
        counts=self.counts if self.scan_running else summary["counts"] if summary else core.summary_counter()
        scan=self.surface(right,padx=17,pady=13)
        self.label(scan,"Scan activity",15,TEXT,PANEL,True).pack(anchor="w")
        self.overview_scan_label=self.label(scan,"In progress" if self.scan_running else "Last recorded scan" if summary else "Not scanned yet",9,MUTED,PANEL)
        self.overview_scan_label.pack(anchor="w",pady=(3,9))
        self.overview_metrics=[]
        metrics=(("Files inspected",counts["files"]),("Detections",counts["detected"]),("Review / incomplete",counts["review"]+counts["incomplete"]+counts["errors"]))
        for i,(label,val) in enumerate(metrics):
            if i:self.frame(scan,BORDER,height=1).pack(fill="x",pady=(2,2))
            row=self.frame(scan);row.pack(fill="x")
            self.label(row,label,10,MUTED,PANEL,wraplength=190,justify="left").pack(side="left",fill="x",expand=True)
            metric=self.label(row,f"{val:,}" if summary or self.scan_running else "—",23,TEXT,PANEL,True);metric.pack(side="right",padx=(7,0))
            self.overview_metrics.append(metric)
        ttk.Button(scan,text="View scan history",command=lambda:self.navigate("History")).pack(fill="x",pady=(10,0))

        tools=self.surface(right,padx=17,pady=12)
        self.label(tools,"Quick tools",14,TEXT,PANEL,True).pack(anchor="w",pady=(0,8))
        for label,destination in (("Device health","Health"),("Check a suspicious link","Link"),("Process activity","Processes"),("Indicator lookup","Intelligence")):
            ttk.Button(tools,text=label,command=lambda d=destination:self.navigate(d)).pack(fill="x",pady=(0,5))
        if os.name=="nt":
            os_status=self.frame(self.body,BG);os_status.pack(fill="x",pady=(2,4))
            tk.Label(os_status,textvariable=self.defender_text,bg=BG,fg=MUTED,font=(FONT[0],9),anchor="w",wraplength=690,justify="left").pack(side="left",fill="x",expand=True)
            ttk.Button(os_status,text="Refresh OS status",command=self.refresh_defender_status).pack(side="right",padx=(8,0))
        self.label(self.body,"No-match results do not guarantee safety. Guard does not upload inspected data.",9,MUTED,BG,wraplength=780,justify="left").pack(anchor="w",pady=(2,6))
        self.refresh_overview()
    def refresh_overview(self):
        if self.page!="Overview" or not hasattr(self,"overview_head") or not self.overview_head.winfo_exists():return
        status=self.monitor_status.get()
        active=self.monitor_running and status.startswith(("Device protection active","Folder protection active","Limited monitoring"))
        health=self.monitor_health
        from .coverage import state as coverage_state
        coverage=coverage_state(health,time.monotonic(),not status.startswith("Limited monitoring")) if active else "off"
        ready=active and coverage=="monitoring" and not self.scan_running
        if self.scan_running:title="Scanning your device";detail="Local inspection in progress. You can follow activity in Scan centre.";color=TEXT
        elif ready:title="Accessible device monitoring" if status.startswith("Device protection active") else "Selected folders monitoring";detail=self.monitor_detail.get();color=GREEN
        elif active:
            title={"engine":"Monitoring · signature engine not ready","stale":"Monitoring · coverage unverified","limited":"Monitoring · limited coverage","pending":"Monitoring · inspection pending","starting":"Monitoring · awaiting first inspection"}.get(coverage,"Monitoring · coverage unverified")
            detail=self.monitor_detail.get()
            if coverage=="stale":detail="Inspection progress is stale or unverified. No safety guarantee."
            color=AMBER
        elif self.monitor_running:title="Protection is starting or interrupted";detail=status;color=AMBER
        else:title="Live protection is off";detail="Run an on-demand scan or turn on continuous monitoring of accessible local volumes.";color=AMBER
        if self.overview_head.cget("text")!=title or self.overview_head.cget("fg")!=color:self.overview_head.configure(text=title,fg=color)
        if self.overview_sub.cget("text")!=detail:self.overview_sub.configure(text=detail)
        c=self.overview_shield
        if self.overview_paint!=color or self.overview_paint_state!=(ready,self.scan_running):
            self.overview_paint=color;self.overview_paint_state=(ready,self.scan_running);c.delete("all");c.create_oval(2,2,114,114,outline="#394453",width=1);c.create_oval(13,13,103,103,outline="#475466",width=1);c.create_arc(2,2,114,114,start=86,extent=118,style="arc",outline=color,width=2)
            c.create_polygon(58,22,88,35,88,58,80,76,58,91,36,76,28,58,28,35,fill="#283445",outline=color,width=3)
            if ready:c.create_line(44,57,54,67,73,46,fill=color,width=4,capstyle="round",joinstyle="round")
            elif self.scan_running:c.create_oval(48,48,68,68,outline=color,width=3);c.create_line(65,65,75,75,fill=color,width=3)
            else:c.create_line(58,42,58,62,fill=color,width=4,capstyle="round");c.create_oval(56,70,60,74,fill=color,outline=color)
        if hasattr(self,"overview_incidents"):
            incidents=f"{len(self.monitor_alerts):,} retained monitoring alerts"
            if self.overview_incidents.get()!=incidents:self.overview_incidents.set(incidents)
        summary=self.last_summary or self.cached_history_summary
        counts=self.counts if self.scan_running else summary.get("counts",{}) if summary else {}
        if hasattr(self,"overview_metrics"):
            for widget,num in zip(self.overview_metrics,("files","detected","review")):
                if not widget.winfo_exists():continue
                value=counts.get(num,0)
                if num=="review":value+=counts.get("incomplete",0)+counts.get("errors",0)+counts.get("skipped",0)+counts.get("hash_only",0)
                shown=f"{value:,}" if counts else "—"
                if widget.cget("text")!=shown:widget.configure(text=shown)
        if hasattr(self,"overview_feed") and self.overview_feed.get()!=self.cached_intel_text:self.overview_feed.set(self.cached_intel_text)
        if hasattr(self,"overview_scan_label") and self.overview_scan_label.winfo_exists():
            label="In progress" if self.scan_running else "Last recorded scan" if summary else "Not scanned yet"
            if self.overview_scan_label.cget("text")!=label:self.overview_scan_label.configure(text=label)
    def page_monitor(self):
        c=self.card("Continuous protection","Control Guard’s local-device monitoring and review detection coverage.")
        tk.Label(c,textvariable=self.monitor_status,bg=PANEL,fg=TEXT if self.monitor_running else MUTED,font=(FONT[0],14,"bold"),anchor="w").pack(fill="x",pady=(8,4))
        tk.Label(c,textvariable=self.monitor_detail,bg=PANEL,fg=MUTED,font=(FONT[0],9),anchor="w",wraplength=730,justify="left").pack(fill="x",pady=(0,5))
        self.label(c,"Runs as a separate user process, even with this window closed. Reopen Guard to review alerts or stop protection. Optional sign-in protection in Settings starts a notification-only session; verify protection after logout or reboot. Polling, not a kernel hook: keep OS protection enabled. Protected paths, links, network/virtual filesystems and offline cloud placeholders are excluded.",9,MUTED,PANEL,wraplength=730,justify="left").pack(anchor="w")
        if not self.engine_available and not self.monitor_running:
            ttk.Button(c,text="Set up Guard's malware engine",style="Accent.TButton",command=self.begin_managed_setup).pack(anchor="w",pady=(5,2))
            self.label(c,"Without a ready signature engine, Guard performs limited local hash and static checks.",9,AMBER,PANEL,wraplength=730,justify="left").pack(anchor="w")
        if os.name=="nt":
            tk.Label(c,textvariable=self.defender_text,bg=PANEL,fg=MUTED,font=(FONT[0],9),anchor="w",wraplength=730,justify="left").pack(fill="x",pady=(3,0))
            self.label(c,"Keep Defender real-time protection enabled. Guard runs an independent inspection layer and never requests Defender exclusions.",9,MUTED,PANEL,wraplength=730,justify="left").pack(anchor="w",pady=(3,0))
            ttk.Button(c,text="Refresh Defender status",command=self.refresh_defender_status).pack(anchor="w",pady=(5,0))
        c=self.card("Monitoring preferences")
        scope_row=self.frame(c);scope_row.pack(fill="x",pady=(8,3))
        self.label(scope_row,"SCAN SCOPE",9,MUTED,PANEL,True).pack(anchor="w",pady=(0,4))
        for mode,title in (("device","Whole device (recommended)"),("folders","Custom personal folders")):
            tk.Radiobutton(scope_row,text=title,variable=self.monitor_scope,value=mode,bg=PANEL,fg=TEXT,selectcolor=PANEL2,activebackground=PANEL,activeforeground=TEXT,font=(FONT[0],10),state="disabled" if self.monitor_running else "normal",command=lambda:self.show("Monitor")).pack(side="left",padx=(0,8))
        if self.monitor_scope.get()=="folders":
            row=self.frame(c);row.pack(fill="x",pady=(3,5));self.monitor_folder_label=self.label(row,", ".join(core.safe_display(r) for r in self.monitor_roots) if self.monitor_roots else "No folders selected",9,TEXT,PANEL,wraplength=625,justify="left");self.monitor_folder_label.pack(side="left",fill="x",expand=True)
            ttk.Button(row,text="Add folder",command=self.monitor_choose,state="disabled" if self.monitor_running else "normal").pack(side="right",padx=(5,0));ttk.Button(row,text="Clear",command=self.monitor_clear,state="disabled" if self.monitor_running else "normal").pack(side="right")
        else:
            self.label(c,"Local volumes discovered automatically; no folder picker.",9,MUTED,PANEL).pack(anchor="w",pady=(0,3))
            ttk.Checkbutton(c,text="Include lightweight background process observations",variable=self.monitor_processes,state="disabled" if self.monitor_running else "normal").pack(anchor="w",pady=(7,4))
            tk.Label(c,textvariable=self.monitor_process_status,bg=PANEL,fg=MUTED,font=(FONT[0],9),anchor="w",wraplength=730,justify="left").pack(fill="x",pady=(0,4))
            self.label(c,"Samples accessible process identities at least 30 seconds apart. Checks a bounded number of small executable files locally; no command lines, memory inspection, automatic process termination or removal.",9,MUTED,PANEL,wraplength=730,justify="left").pack(anchor="w",pady=(0,4))

        restricted=core.elevated()
        if restricted and not self.monitor_running:
            self.monitor_policy.set("notify");self.monitor_review.set(False)
        self.label(c,core.access_description(),9,MUTED,PANEL,wraplength=730,justify="left").pack(anchor="w",pady=(6,0))
        policy_row=self.frame(c);policy_row.pack(fill="x",pady=(9,4));self.label(policy_row,"RESPONSE TO ELIGIBLE PERSONAL THREATS",9,MUTED,PANEL,True).pack(anchor="w",pady=(0,4))
        for choice,title in (("notify","Notify"),("quarantine","Quarantine"),("purge","Permanently delete")):
            rb=tk.Radiobutton(policy_row,text=title,variable=self.monitor_policy,value=choice,bg=PANEL,fg=TEXT,selectcolor=PANEL2,activebackground=PANEL,activeforeground=TEXT,font=(FONT[0],10),state="disabled" if self.monitor_running or (restricted and choice!="notify") else "normal");rb.pack(side="left",padx=(0,6))
        ttk.Checkbutton(c,text="Temporarily isolate eligible unconfirmed indicators pending my review",variable=self.monitor_review,state="disabled" if self.monitor_running or restricted else "normal").pack(anchor="w",pady=4)
        ttk.Checkbutton(c,text="Request native OS notifications (in-app alerts always retained)",variable=self.monitor_native,state="disabled" if self.monitor_running else "normal").pack(anchor="w",pady=4)
        row=self.frame(c);row.pack(fill="x",pady=(8,0));ttk.Button(row,text="Turn on protection",style="Accent.TButton",command=self.begin_monitor,state="disabled" if self.monitor_running else "normal").pack(side="left",padx=(0,8));ttk.Button(row,text="Stop monitoring",command=self.stop_monitor,state="normal" if self.monitor_running else "disabled").pack(side="left")
        tk.Label(c,textvariable=self.monitor_notice,bg=PANEL,fg=AMBER,font=(FONT[0],9),anchor="w",wraplength=730,justify="left").pack(fill="x",pady=(4,0))
        self.label(self.body,"Recent monitoring alerts",13,TEXT,BG,True).pack(anchor="w",pady=(0,6))
        table=self.table_frame(self.body,("status","path","action"),height=6,expand=False)
        for col,title,w in (("status","Result",100),("path","File",300),("action","Action",365)):table.heading(col,text=title);table.column(col,width=w,minwidth=70)
        self.monitor_table=table;self.monitor_visible=[];self.refresh_monitor_alerts()
        row=self.frame(self.body,BG);row.pack(fill="x",pady=(6,0));ttk.Button(row,text="Review selected alert",command=self.show_monitor_alert).pack(side="left",padx=(0,8));ttk.Button(row,text="Open quarantine",command=lambda:self.show("Quarantine")).pack(side="left")
    def refresh_monitor_alerts(self):
        if self.page!="Monitor" or not hasattr(self,"monitor_table") or not self.monitor_table.winfo_exists():return
        table=self.monitor_table
        selected=table.selection();old=self.monitor_visible[int(selected[0])] if selected and int(selected[0])<len(self.monitor_visible) else None
        position=table.yview()[0]
        self.monitor_visible=list(reversed(self.monitor_alerts[-100:]))
        table.delete(*table.get_children())
        for i,a in enumerate(self.monitor_visible):
            table.insert("","end",iid=str(i),values=(STATUS.get(a.get("status",""),a.get("status","")),a.get("path",""),a.get("action","")))
            if old is not None and old==a:table.selection_set(str(i))
        if old is not None:table.yview_moveto(position)
    def monitor_choose(self):
        if self.monitor_running or self.monitor_scope.get()!="folders":return
        p=filedialog.askdirectory(parent=self.root,title="Choose a personal folder to monitor",initialdir=Path.home()/"Downloads")
        if p:
            try:policy=monitor.validate_policy(monitor.Policy(tuple(self.monitor_roots+[Path(p)]),native_notifications=False));self.monitor_roots=list(policy.roots)
            except (OSError,ValueError) as e:messagebox.showwarning("Monitor folder",str(e));return
            self.show("Monitor")
    def monitor_clear(self):
        if not self.monitor_running:self.monitor_roots=[];self.show("Monitor")
    def begin_monitor(self):
        self.refresh_background(force=True)
        if self.scan_running or self.update_running or self.monitor_running:messagebox.showwarning("Monitor","Finish current operation first.");return
        scope=self.monitor_scope.get();observe=scope=="device" and self.monitor_processes.get()
        try:p=monitor.validate_policy(monitor.Policy(tuple(self.monitor_roots) if scope=="folders" else (),self.monitor_policy.get(),self.monitor_review.get(),self.monitor_native.get(),scope=scope))
        except (OSError,ValueError) as e:messagebox.showwarning("Monitor",str(e));return
        detail=("Monitor accessible local volumes automatically, including existing and changed files, in a separate background process until you stop protection or the OS ends the process. The first sweep and revisits take time; inaccessible, network, virtual and linked paths are excluded. This does not block execution or replace OS protection." if scope=="device" else "Monitor selected personal folders in a separate background process until you stop protection or the OS ends it, including existing and changed accessible files.")+" No device file or hash is uploaded by Guard. Automatic isolation/deletion, if explicitly enabled, is limited to eligible owned files in Downloads, Desktop and Documents; other detections notify only."
        if observe:detail+="\n\nBackground process observation: sample accessible process identities and check a bounded set of small local executable files. Findings notify only; never terminate or automatically isolate a running process."
        if not self.engine_available:detail+= "\n\nSIGNATURE ENGINE NOT READY: this session may be limited to hash and static checks. Use Set up Guard malware engine first for broad signature scanning."
        if p.confirmed=='purge':detail+="\n\nPERMANENT DELETION ENABLED: confirmed actual local-engine detections in eligible files will first be moved to quarantine, verified, then permanently deleted with no recovery. This can destroy a false-positive file. No SSD physical-erasure guarantee. Harmless EICAR tests are excluded."
        elif p.confirmed=='quarantine':detail+="\n\nConfirmed detections in eligible personal files are temporarily isolated."
        if p.isolate_review:detail+="\n\nEligible uncertain indicators will be moved to reversible quarantine for your decision. Privacy-only findings and unsafe/shared paths are not moved."
        if not messagebox.askyesno("Enable live protection",detail+"\n\nStart with these settings?",parent=self.root):return
        if p.confirmed=='purge':
            phrase=simpledialog.askstring("Permanent deletion confirmation","Type DELETE CONFIRMED to authorize irreversible automatic deletion during this monitoring session (including after this window closes):",parent=self.root)
            if phrase!='DELETE CONFIRMED':return
        try:background.start(p,allow_purge=p.confirmed=="purge",observe_processes=observe)
        except (OSError,ValueError,background.Busy) as e:
            messagebox.showwarning("Live protection",str(e),parent=self.root);return
        self.refresh_background(force=True);self.show("Monitor")
    def stop_monitor(self):
        try:requested=background.request_stop()
        except (OSError,ValueError,background.Busy) as e:
            self.monitor_notice.set(str(e))
            if self.install_request:
                self.install_request=None;self.update_progress.set("Could not stop background protection; update not started.")
                messagebox.showwarning("App update",str(e),parent=self.root)
            return
        self.refresh_background(force=True)
        if requested:self.monitor_status.set("Stopping background protection…")
    def refresh_background(self,force=False):
        def setvar(variable,value):
            if variable.get()!=value:variable.set(value)
        now=time.monotonic()
        if force:
            # Explicit start/stop/install decisions need current authoritative state.
            self._monitor_poll.invalidate()
            data=background.snapshot();records=monitor.read_alerts()
            self._last_observation=now;self.monitor_next=now+1
        else:
            result=self._monitor_poll.take()
            if now>=self.monitor_next:
                events=self.monitor_events;session=self.monitor_session;read_due=now>=self.monitor_alert_poll
                def collect():
                    row=background.snapshot()
                    alerts=monitor.read_alerts() if read_due or row.get("alerts",0)!=events or row.get("session")!=session else None
                    return row,alerts
                if self._monitor_poll.request(collect):self.monitor_next=now+1
            if result is None:
                if now-self._last_observation>15 and self.monitor_phase!="unknown":
                    self.monitor_running=True;self.monitor_phase="unknown";self.monitor_health=None
                    setvar(self.monitor_status,"Background status read delayed")
                    setvar(self.monitor_detail,"Waiting for verified worker status; coverage is unknown.")
                return
            ok,value,finished=result
            if not ok or now-finished>15:data={"active":True,"phase":"unknown","notice":"Background status read failed or was delayed."};records=None
            else:data,records=value
            self._last_observation=finished
        was_active=self.monitor_running
        session=data.get("session");new_session=session is not None and session!=self.monitor_session
        self.monitor_running=bool(data.get("active"));self.monitor_phase=data.get("phase","off")
        if new_session:
            self.monitor_session=session;policy=data.get("policy",{})
            mode=policy.get("scope")
            if mode in ("device","folders"):self.monitor_scope.set(mode)
            if policy.get("confirmed") in ("notify","quarantine","purge"):self.monitor_policy.set(policy["confirmed"])
            if type(policy.get("isolate_review")) is bool:self.monitor_review.set(policy["isolate_review"])
            if type(policy.get("native_notifications")) is bool:self.monitor_native.set(policy["native_notifications"])
            self.monitor_processes.set(data.get("process_observation_authorized") is True)
            roots=policy.get("roots",[])
            if isinstance(roots,list) and len(roots)<=8 and all(isinstance(p,str) for p in roots):self.monitor_roots=[Path(p) for p in roots]
        phase=self.monitor_phase;engine=data.get("engine","");version=data.get("engine_version","")
        self.monitor_health=data.get("health") if phase=="running" else None
        if phase=="running":
            title=("Device protection active · " if self.monitor_scope.get()=="device" else "Folder protection active · ") if version else "Limited monitoring · "
            setvar(self.monitor_status,title+engine)
            h=self.monitor_health
            if h is None:setvar(self.monitor_detail,"Background worker is checking existing and changed files.")
            elif not 0<=now-h["time"]<120:
                setvar(self.monitor_status,"Background coverage status stale")
                setvar(self.monitor_detail,"Worker heartbeat is alive, but inspection progress is over two minutes old. Coverage is unknown.")
                self.monitor_health=None
            elif h.get("scope")=="device":setvar(self.monitor_detail,f"{h['volumes']} local volume(s) · {h['sweeps']:,} completed sweep(s) · {h['visited']:,} entries this sweep · {h['scanned']:,} files inspected · {h['alerts']} alerts · {h['errors']} errors · {h['skipped']} skipped. {h['warning']}")
            else:setvar(self.monitor_detail,f"{h['tracked']:,} tracked · {h['scanned']:,} scanned · {h['pending']:,} awaiting inspection · {h['alerts']} alerts · {h['errors']} errors · {h['skipped']} skipped"+(f" · {h['warning']}" if h['warning'] else ""))
        elif phase=="starting":
            setvar(self.monitor_status,"Starting background protection…");setvar(self.monitor_detail,"Waiting for the separate worker and engine.")
        elif phase=="stopping":
            setvar(self.monitor_status,"Stopping background protection…");setvar(self.monitor_detail,"Waiting for the worker to finish its current safe operation and exit.")
        elif phase=="unknown":
            setvar(self.monitor_status,"Background worker status unverified");setvar(self.monitor_detail,"Protection coverage is unknown; no safety claim. Retry stopping or reopen Guard.")
        elif phase=="failed":
            setvar(self.monitor_status,"Live protection off · worker stopped");setvar(self.monitor_detail,"Background protection stopped or could not start. Turn it on again after reviewing the notice.")
        else:
            setvar(self.monitor_status,"Live protection off")
            if session:setvar(self.monitor_detail,"Background worker is stopped. Turn on protection to resume.")
        ph=data.get("process_health")
        if self.monitor_running and data.get("process_observation_authorized") is True and phase=="running":
            if not ph:setvar(self.monitor_process_status,"Process observation starting · awaiting first sample")
            elif time.time()-ph["sample_time"]>150 or time.time()-ph["sample_time"]<-5:setvar(self.monitor_process_status,"Process observation status stale · coverage unknown")
            else:setvar(self.monitor_process_status,f"{ph['observed']} processes observed · {ph['inspected']} local images inspected · {ph['queued']} queued · {ph['alerts']} findings · {ph['errors']} errors"+(" · "+ph["warning"] if ph.get("warning") else ""))
        elif self.monitor_running and data.get("process_observation_authorized") is True:setvar(self.monitor_process_status,"Process observation not confirmed active")
        else:setvar(self.monitor_process_status,"Background process observation off")
        if hasattr(self,"overview_process"):
            setvar(self.overview_process,self.monitor_process_status.get())
        notice=data.get("notice","")
        if self.monitor_running and data.get("version") and data["version"]!=__version__:
            notice="An earlier Guard version is still monitoring. Stop it and enable protection with this version."
        if notice:setvar(self.monitor_notice,notice)
        elif new_session:setvar(self.monitor_notice,"")
        if records is not None:
            self.monitor_events=data.get("alerts",0);self.monitor_alert_poll=now+5
            latest=data.get("last_alert")
            if isinstance(latest,dict) and latest.get("status") in ("review","detected") and latest not in records:records=(records+[latest])[-monitor.MAX_ALERTS:]
            if records and records!=self.monitor_alerts:
                self.monitor_alerts=records;self.refresh_monitor_alerts()
            if self.monitor_events and self.monitor_running:setvar(self.state,f"{self.monitor_events} MONITOR ALERT(S)")
        # Rebuild control availability only upon transitions, preserving alert selection.
        if (was_active!=self.monitor_running or new_session):
            # The dashboard already binds live state and refreshes the
            # artwork in place. Destroying/rebuilding it caused a visible
            # unmapped interval on background transitions (including startup).
            if self.page=="Overview":self.refresh_overview()
            elif self.page=="Monitor":self.show("Monitor")
        if was_active!=self.monitor_running and self.page=="Scan":self.sync_progress()
        if was_active and not self.monitor_running and not self.engine_available:self.probe_engine()
        if was_active and not self.monitor_running and self.install_request:self.start_windows_download()
    def show_monitor_alert(self):
        ids=self.monitor_table.selection()
        if not ids:return
        rows=self.monitor_visible;idx=int(ids[0])
        if idx>=len(rows):return
        a=rows[idx];detail=f"{a.get('path','')}\n{a.get('time','')}\n\n{a.get('action','')}\n{a.get('signature','')}\n"+"\n".join(a.get('evidence',[]))
        if a.get('quarantine_id'):detail+="\n\nOpen Quarantine to review, restore or keep this file. Permanently delete is available only for confirmed detections. Stop monitoring before restoring."
        messagebox.showinfo("Monitoring alert",detail,parent=self.root)
    def page_scan(self):
        c=self.card("Scan options","Select the kind of local inspection you want to run. No files are sent away from your device.")
        modes=self.frame(c);modes.pack(fill="x",pady=(12,3))
        self.scan_mode_cards={}
        for i,(mode,txt,desc) in enumerate((("quick","Quick scan","Common personal folders"),("full","Full scan","Accessible local volumes"),("custom","Custom scan","Selected file or folder"))):
            if i:self.frame(modes,BORDER,height=1).pack(fill="x",padx=5)
            row=self.frame(modes);row.pack(fill="x",pady=6)
            rb=tk.Radiobutton(row,text=txt,variable=self.mode,value=mode,bg=PANEL,fg=TEXT,selectcolor=PANEL2,activebackground=PANEL,activeforeground=TEXT,font=(FONT[0],11,"bold"),anchor="w",command=self.update_targets)
            rb.pack(side="left",padx=(0,12),pady=2)
            self.label(row,desc,10,MUTED,PANEL,wraplength=340,justify="left").pack(side="right",anchor="e")
            self.scan_mode_cards[mode]=rb
        self.target_label=self.label(c,"",9,MUTED,PANEL,wraplength=710,justify="left");self.target_label.pack(fill="x",pady=(8,10))
        actions=self.frame(c);actions.pack(fill="x")
        ttk.Button(actions,text="Choose folder",command=self.pick_folder).pack(side="left",padx=(0,8));ttk.Button(actions,text="Choose file",command=self.pick_file).pack(side="left",padx=(0,8))
        ttk.Checkbutton(c,text="Include local permission privacy checks (Linux)",variable=self.privacy).pack(anchor="w",pady=10)
        self.update_targets()
        p=self.card("Scan activity","The current file and measured progress appear here. Full-device file totals are not estimated.")
        self.current=self.label(p,self.progress_path.get(),10,MUTED,PANEL,wraplength=730,justify="left");self.current.pack(fill="x",pady=(8,8))
        self.bar=ttk.Progressbar(p,mode="indeterminate");self.bar.pack(fill="x",pady=(4,9))
        self.live=self.label(p,self.stats_string(),10,TEXT,PANEL,True,wraplength=710,justify="left");self.live.pack(anchor="w",pady=(2,10))
        buttons=self.frame(p);buttons.pack(fill="x")
        self.start_button=ttk.Button(buttons,text="Start scan",style="Accent.TButton",command=lambda:self.start(self.mode.get()));self.start_button.pack(side="left",padx=(0,8))
        self.stop_button=ttk.Button(buttons,text="Stop",command=self.cancel.set);self.stop_button.pack(side="left",padx=(0,8))
        ttk.Button(buttons,text="View results",command=lambda:self.show("Results")).pack(side="left")
        if os.name=="nt":
            ttk.Button(c,text="Microsoft Defender custom scan",command=self.defender_scan).pack(anchor="w",pady=(9,0))
        self.label(c,core.access_description(),9,MUTED,PANEL,wraplength=730,justify="left").pack(anchor="w",pady=(6,0))
        self.sync_progress()
    def defender_access_help(self):
        messagebox.showinfo("Microsoft Defender",core.access_description()+"\n\nFor Defender scanning or definition updates, open Windows Security and use Virus & threat protection. You do not need to elevate Guard for its own scans.",parent=self.root)
    def defender_scan(self):
        if self.scan_running or self.update_running or self.monitor_running:
            messagebox.showinfo("Microsoft Defender","A Guard scan, update, or live monitoring session is active. Stop that Guard task before requesting a separate Defender batch scan to avoid overlapping inspections. Guard never changes Defender real-time settings.");return
        if not core.verified_elevated():
            self.defender_access_help();return
        p=filedialog.askdirectory(parent=self.root,title="Select local folder for Defender custom scan")
        if not p:return
        if not messagebox.askyesno("Defender custom scan","Run Defender's documented custom scan with remediation disabled? This is separate from Guard's byte-level scan. Defender's existing cloud and real-time policies still apply. The service scan may continue after closing a client; Guard will wait and will not cancel other scans."):return
        self.background_action("Defender custom scan",lambda:core.defender_custom_scan(p))
    def update_targets(self):
        if not hasattr(self,"target_label") or not self.target_label.winfo_exists():return
        mode=self.mode.get()
        for name,tile in getattr(self,"scan_mode_cards",{}).items():
            if tile.winfo_exists():tile.configure(fg=TEXT if mode==name else MUTED,selectcolor="#4B303E" if mode==name else PANEL2)
        roots=core.quick_roots() if mode=="quick" else core.full_roots() if mode=="full" else self.selected_roots
        self.target_label.configure(text="Target: "+(", ".join(core.safe_display(r) for r in roots[:6]) if roots else "Choose a file or folder first.")+(" …" if len(roots)>6 else ""))
    def pick_folder(self):
        p=filedialog.askdirectory(parent=self.root)
        if p:self.mode.set("custom");self.selected_roots=[Path(p)];self.update_targets()
    def pick_file(self):
        p=filedialog.askopenfilename(parent=self.root)
        if p:self.mode.set("custom");self.selected_roots=[Path(p)];self.update_targets()
    def stats_string(self):
        c=self.counts;return f"{c['files']:,} files  ·  {format_bytes(c['bytes'])} read  ·  {c['detected']} detections  ·  {c['review']} review  ·  {c['incomplete']+c['errors']} incomplete/errors  ·  {c['skipped']} skipped"
    def page_results(self):
        self.label(self.body,"Review detections, contextual indicators, and access/coverage warnings. No match is not a guarantee of safety.",10,MUTED,BG,wraplength=730,justify="left").pack(anchor="w",pady=(0,12))
        self.results_stats=self.label(self.body,self.stats_string(),10,TEXT,BG,True);self.results_stats.pack(anchor="w",pady=(0,10))
        table=self.table_frame(self.body,("status","path","reason"),height=10)
        table.heading("status",text="Result");table.heading("path",text="File");table.heading("reason",text="Evidence")
        table.column("status",width=120,minwidth=100);table.column("path",width=285,minwidth=170);table.column("reason",width=310,minwidth=160)
        table.tag_configure("detected",foreground="#FF8590");table.tag_configure("review",foreground=AMBER);table.tag_configure("incomplete",foreground=AMBER);table.tag_configure("errors",foreground=AMBER)
        self.result_table=table;self.row_map={}
        for iid,item in self.findings.items():self.insert_finding(iid,item)
        table.bind("<<TreeviewSelect>>",lambda e:self.detail())
        self.detail_text=tk.Text(self.body,height=7,bg=PANEL,fg=TEXT,font=(FONT[0],10),relief="flat",bd=0,padx=12,pady=10,wrap="word",state="disabled")
        self.detail_text.pack(fill="x",pady=(12,8));self.set_detail("Select a finding to inspect its evidence.")
        a=self.frame(self.body,BG);a.pack(fill="x")
        self.quarantine_button=ttk.Button(a,text="Move confirmed file to quarantine",command=self.do_quarantine,state="disabled");self.quarantine_button.pack(side="left")
        from . import reviewed_ui
        ttk.Button(a,text="Review selected hash",command=lambda:reviewed_ui.review_selected_finding(self)).pack(side="left",padx=(8,0))
        ttk.Button(a,text="Export retained findings (JSON)",command=self.export_findings).pack(side="right")
        self.label(self.body,f"Only review-worthy rows are retained (up to {self.log_limit:,}); CLI JSONL export can retain all individual results.",9,MUTED,BG,wraplength=750).pack(anchor="w",pady=10)
    def insert_finding(self,iid,item):
        if not self.result_table.winfo_exists():return
        self.row_map[iid]=item
        self.result_table.insert("", "end",iid=iid,values=(STATUS.get(item.status,item.status),core.safe_display(item.path),core.safe_display(item.signature or "; ".join(item.evidence))[:180]),tags=(item.status,))
    def set_detail(self,s):
        self.detail_text.configure(state="normal");self.detail_text.delete("1.0","end");self.detail_text.insert("1.0",s);self.detail_text.configure(state="disabled")
    def detail(self):
        ids=self.result_table.selection()
        if not ids:return
        item=self.row_map[ids[0]]
        self.set_detail(f"{core.safe_display(item.path)}\n{STATUS.get(item.status,item.status)} · {item.file_type or 'unclassified'} · {format_bytes(item.size)}\nSHA-256: {item.sha256 or 'Not available'}\nSignature: {core.safe_display(item.signature or 'None')}\n"+"\n".join(core.safe_display(x) for x in item.evidence))
        self.quarantine_button.configure(state="normal" if item.confirmed and item.status=="detected" and not self.scan_running else "disabled")
    def export_findings(self):
        p=filedialog.asksaveasfilename(defaultextension=".json",filetypes=[("JSON report","*.json")],parent=self.root)
        if not p:return
        try:
            with open(p,"x",encoding="utf-8") as f:json.dump({"version":__version__,"summary":self.last_summary,"retained_findings":[i.as_dict() for i in self.findings.values()]},f,ensure_ascii=True,indent=2)
            messagebox.showinfo("Export","Report saved locally.")
        except FileExistsError:messagebox.showwarning("Export","File exists. Choose a new name; Guard never overwrites an export.")
        except OSError as e:messagebox.showerror("Export",str(e))
    def do_quarantine(self):
        ids=self.result_table.selection()
        if not ids or self.scan_running:return
        item=self.row_map[ids[0]]
        if not messagebox.askyesno("Confirm recoverable move",f"Move only this confirmed detection?\n{core.safe_display(item.path)}\n\nNo file is permanently deleted. You can restore it later."):return
        self.background_action("Quarantine",lambda:core.quarantine(item))
    def page_quarantine(self):
        c=self.card("Recoverable isolation","Only explicitly selected, confirmed detections from personal folders can be moved. System files, links, elevated sessions and different filesystems are refused. Restore never overwrites another file.")
        items=core.quarantine_items();self.label(c,f"{sum(i.get('status')=='quarantined' for i in items)} isolated item(s)",12,TEXT,PANEL,True).pack(anchor="w",pady=(14,0))
        table=self.table_frame(self.body,("status","file","signature"),height=10)
        for key,title,width in (("status","State",115),("file","Original path",340),("signature","Signature",260)):table.heading(key,text=title);table.column(key,width=width)
        for i in items:table.insert("","end",iid=i["id"],values=(i.get("status"),core.safe_display(i.get("original","")),core.safe_display(i.get("signature",""))))
        self.qtable=table
        row=self.frame(self.body,BG);row.pack(fill="x");ttk.Button(row,text="Restore selected file",command=self.do_restore).pack(side="left",padx=(0,8));ttk.Button(row,text="Permanently delete confirmed",command=self.do_purge).pack(side="left")
        self.label(self.body,"Restoring an infected file can reintroduce the threat. Review carefully.",10,AMBER,BG,wraplength=730,justify="left").pack(anchor="w",pady=10)
    def do_restore(self):
        if self.monitor_running:messagebox.showwarning("Restore","Stop monitoring before restoring a file.");return
        rows=self.qtable.selection()
        if not rows:return
        if messagebox.askyesno("Restore file","This may restore malware to its original path. Restore only if you know it is safe. Continue?"):self.background_action("Restore",lambda:core.restore(rows[0]))
    def do_purge(self):
        if self.monitor_running:messagebox.showwarning("Purge","Stop monitoring before deleting from quarantine.");return
        rows=self.qtable.selection()
        if not rows:return
        qid=rows[0];item=next((x for x in core.quarantine_items() if x.get('id')==qid),None)
        if not item or item.get('confirmed') is not True or item.get('status')!='quarantined' or item.get('harmless_test'):
            messagebox.showwarning("Purge","Only eligible confirmed real engine detections can be permanently deleted. Review-only or test files cannot be purged.");return
        if messagebox.askyesno("Permanent deletion",f"Permanently delete the verified quarantined payload?\n{core.safe_display(item.get('original',''))}\n\nThis cannot be restored. Audit metadata is retained. Physical SSD erasure cannot be guaranteed."):
            self.background_action("Purge confirmed payload",lambda:core.purge(qid))
    def page_privacy(self):
        c=self.card("Local privacy audit","Guard's optional Linux permission checks report potentially sensitive filenames that allow access by other users, and world-writable executable files. No credentials, file text or private data are sent anywhere.")
        self.label(c,"WINDOWS",9,RED,PANEL,True).pack(anchor="w",pady=(18,4))
        self.label(c,"POSIX permission bits do not represent Windows ACLs. This release does not pretend to audit Windows permissions.",10,MUTED,PANEL,wraplength=710,justify="left").pack(anchor="w")
        self.label(c,"CONTROL",9,RED,PANEL,True).pack(anchor="w",pady=(18,5));ttk.Checkbutton(c,text="Include permission checks in scans",variable=self.privacy).pack(anchor="w")
        ttk.Button(c,text="Choose a custom scan",command=lambda:self.show("Scan")).pack(anchor="w",pady=(14,0))
        self.card("No cloud scanning","File contents remain on this device. The optional official signature updater contacts the ClamAV update infrastructure only when you activate it.")
    def page_history(self):
        self.label(self.body,"Summary counts only. No paths, usernames, file contents or hashes are stored in scan history.",10,MUTED,BG,wraplength=740).pack(anchor="w",pady=(0,12))
        t=self.table_frame(self.body,("time","engine","files","detected","incomplete"),height=13)
        for key,title,w in (("time","Completed",170),("engine","Engine",240),("files","Files",80),("detected","Detections",90),("incomplete","Incomplete/errors",130)):
            t.heading(key,text=title);t.column(key,width=w)
        for r in reversed(core.read_history()):
            try:c=r["counts"];t.insert("","end",values=(r["finished"][:19].replace("T"," ")+(" UTC"),r["engine"],c["files"],c["detected"],c["errors"]+c["incomplete"]))
            except (TypeError,KeyError):continue
    def page_updates(self):
        app=self.card("Application updates","Installed version and signed release channel.")
        self.label(app,"INSTALLED VERSION",8,MUTED,PANEL,True).pack(anchor="w",pady=(12,3))
        self.label(app,__version__,23,TEXT,PANEL,True).pack(anchor="w")
        tk.Label(app,textvariable=self.update_status,bg=PANEL,fg=MUTED,font=(FONT[0],10),anchor="w",wraplength=730,justify="left").pack(fill="x",pady=(3,8))
        a=self.frame(app);a.pack(fill="x");self.update_check_button=ttk.Button(a,text="Check for updates",style="Accent.TButton",command=self.check_app_update);self.update_check_button.pack(side="left",padx=(0,8))
        self.update_install_button=ttk.Button(a,command=self.download_update);self.update_install_button.pack(side="left",padx=(0,8))
        if os.name=="nt":self.label(app,"Signed installer updates run directly from Guard and reopen the new app. No folder selection needed.",9,MUTED,PANEL,wraplength=730,justify="left").pack(anchor="w",pady=(5,0))
        self.update_cancel_button=ttk.Button(a,text="Stop current task",command=lambda:self.cancel.set());self.update_cancel_button.pack(side="left")
        tk.Label(app,textvariable=self.update_progress,bg=PANEL,fg=GREEN,font=(FONT[0],9),anchor="w").pack(fill="x")
        self.upbar=ttk.Progressbar(app,mode="determinate",maximum=100,variable=self.update_percent);self.upbar.pack(fill="x",pady=(6,0))
        self.refresh_update_controls()
        self.auto_update.controls(app)
        c=self.card("Malware engine & definitions","Install or refresh the real local signature engine. Guard does not change Microsoft Defender.")
        tk.Label(c,textvariable=self.engine_text,bg=PANEL,fg=TEXT,font=(FONT[0],10),wraplength=730,justify="left",anchor="w").pack(fill="x",pady=(6,6))
        a=self.frame(c);a.pack(fill="x");ttk.Button(a,text="Set up / refresh Guard engine",style="Accent.TButton",command=self.begin_managed_setup,state="disabled" if self.update_running or self.monitor_running else "normal").pack(side="left",padx=(0,8));ttk.Button(a,text="Refresh status",command=self.probe_engine).pack(side="left",padx=(0,8))
        self.auto_update.definition_label(c)
        ttk.Button(c,text="Update separately installed ClamAV",command=self.begin_update).pack(anchor="w",pady=(5,0))
        self.label(c,"Official ClamAV engine installs into Guard's own per-user storage. No manual folder, system service or Defender changes.",9,MUTED,PANEL,wraplength=730,justify="left").pack(anchor="w",pady=(7,0))
        if os.name=="nt":
            tk.Label(c,textvariable=self.defender_text,bg=PANEL,fg=MUTED,font=(FONT[0],9),anchor="w",wraplength=700,justify="left").pack(fill="x",pady=(8,4))
            a=self.frame(c);a.pack(fill="x")
            ttk.Button(a,text="Refresh Defender status",command=self.refresh_defender_status).pack(side="left",padx=(0,8))
            ttk.Button(a,text="Update Microsoft Defender definitions",command=self.begin_defender_update).pack(side="left")
        t=self.card("Threat intelligence","Investigate exact local fingerprints and manage source provenance.")
        ttk.Button(t,text="Open threat intelligence",command=lambda:self.navigate("Intelligence")).pack(anchor="w")
    def page_intelligence(self):
        lookup=self.card("Indicator lookup","Investigate an exact SHA-256 against your local intelligence sources and review history.")
        self.indicator_input=tk.StringVar(value="")
        self.indicator_result=tk.StringVar(value="Enter a SHA-256 fingerprint. The lookup stays entirely on this device.")
        entry=ttk.Entry(lookup,textvariable=self.indicator_input);entry.pack(fill="x",pady=(8,5))
        a=self.frame(lookup);a.pack(fill="x")
        self.indicator_lookup_button=ttk.Button(a,text="Look up locally",style="Accent.TButton",command=self.lookup_indicator);self.indicator_lookup_button.pack(side="left",padx=(0,8))
        ttk.Button(a,text="Clear",command=lambda:(self.indicator_input.set(""),self.indicator_result.set("Enter a SHA-256 fingerprint. The lookup stays entirely on this device."))).pack(side="left")
        tk.Label(lookup,textvariable=self.indicator_result,bg=PANEL,fg=TEXT,font=(FONT[0],10),wraplength=730,justify="left",anchor="w").pack(fill="x",pady=(8,0))
        t=self.card("Threat intelligence","Local hash indicators are contextual evidence, not automatic malware verdicts.")
        self.label(t,textvariable=self.intel_update_title,size=11,fg=TEXT,bold=True).pack(anchor="w",pady=(7,5))
        self.label(t,textvariable=self.intel_update_details,size=9,fg=MUTED,wraplength=700,justify="left").pack(anchor="w")
        a=self.frame(t);a.pack(fill="x",pady=(10,0));ttk.Button(a,text="Import a local hash list",command=self.import_intel).pack(side="left",padx=(0,8));ttk.Button(a,text="Refresh MalwareBazaar",command=self.update_bazaar).pack(side="left",padx=(0,8));ttk.Button(a,text="Manage sources",command=self.manage_intel).pack(side="left")
        self.label(t,"Feed matches are review-only. No on-device file or hash is sent to any feed.",9,MUTED,PANEL,wraplength=730).pack(anchor="w",pady=(7,0))
        from . import reviewed_ui
        reviewed_ui.controls(self,t)
    def lookup_indicator(self):
        value=self.indicator_input.get().strip()
        if self.scan_running or self.update_running:return
        if not intel.HASH.fullmatch(value):
            self.indicator_result.set("Enter exactly 64 hexadecimal SHA-256 characters.");return
        self.indicator_request=value
        self.indicator_result.set("Looking up local evidence…")
        self.background_action("Local indicator lookup",lambda:intel.inspect_digest(value),allow_monitor=True)
    def refresh_update_controls(self):
        # Keep the existing page and therefore scroll position, focus and progress.
        if self.page!="Updates" or not hasattr(self,"update_check_button") or not self.update_check_button.winfo_exists():return
        busy=self.update_running or self.scan_running or bool(self.install_request)
        label="Install verified update" if self.staged_installer else "Download & install" if os.name=="nt" and self.release and self.release["artifact"]["name"].endswith("-Setup.exe") else "Download verified update"
        def change(widget,**values):
            delta={k:v for k,v in values.items() if str(widget.cget(k))!=v}
            if delta:widget.configure(**delta)
        change(self.update_check_button,state="disabled" if busy else "normal")
        change(self.update_install_button,text=label,state="normal" if not busy and (self.staged_installer or (self.release and self.release.get("available"))) else "disabled")
        change(self.update_cancel_button,state="normal" if self.update_running else "disabled")
    def page_settings(self):
        startup=self.card("Protection at sign-in","Optional per-user startup. Guard starts a fresh whole-device background session in notification-only mode. No automatic isolation, deletion, or process observation is carried over.")
        info=login_startup.status()
        self.label(startup,core.safe_display(info.get("detail","Unavailable")),10,MUTED,PANEL,wraplength=730,justify="left").pack(anchor="w",pady=(5,8))
        state=info.get("state")
        row=self.frame(startup);row.pack(fill="x")
        ttk.Button(row,text="Enable at sign-in",style="Accent.TButton",state="normal" if info.get("eligible") and state=="off" else "disabled",command=lambda:self.set_login_protection(True)).pack(side="left",padx=(0,8))
        ttk.Button(row,text="Disable sign-in protection",state="normal" if state in ("enabled","stale") else "disabled",command=lambda:self.set_login_protection(False)).pack(side="left")
        if not info.get("eligible"):self.label(startup,"Use a normal per-user installed copy to enable this feature. Portable or elevated sessions cannot register startup.",9,MUTED,PANEL,wraplength=730,justify="left").pack(anchor="w",pady=(6,0))
        access=self.card("App access","The permissions of this running Guard session.")
        self.label(access,core.access_description(),10,TEXT,PANEL,wraplength=730,justify="left").pack(anchor="w",pady=(6,0))
        if os.name=="nt":ttk.Button(access,text="Open Windows Security",command=self.open_windows_security).pack(anchor="w",pady=(8,0))
        c=self.card("Data controls");ttk.Checkbutton(c,text="Save only scan summary history locally",variable=self.history_enabled).pack(anchor="w",pady=8)
        self.label(c,"No automatic file upload, unconsented deletion or kernel-level interception. Explicit response choices apply only to eligible files. Guard works alongside your operating-system protection.",10,MUTED,PANEL,wraplength=730,justify="left").pack(anchor="w")
        c=self.card("Update and detection sources","ClamAV and Defender use their native update tools. Additional hashes are compared locally; imported feed matches do not authorize quarantine.")
        ttk.Button(c,text="Open update center",command=lambda:self.show("Updates")).pack(anchor="w",pady=(12,0))
        c=self.card("About ThreatIntercept Guard",f"Version {__version__}  •  Local-first endpoint security and device monitoring. Application updates verify the publisher signature and package SHA-256. Windows installers run only after your approval.")
    def open_windows_security(self):
        try:os.startfile("windowsdefender:")
        except (OSError,AttributeError):messagebox.showinfo("Windows Security","Open Start → Windows Security → Virus & threat protection.",parent=self.root)
    def set_login_protection(self,enabled):
        detail=("Register Guard to start a new notification-only background protection session when you sign in? No destructive policy or process observation will carry over. You can turn this off from Settings." if enabled else "Remove Guard's exact sign-in entry? This will not stop a currently running protection session.")
        if not messagebox.askyesno("Protection at sign-in",detail,parent=self.root):return
        try:login_startup.set_enabled(enabled)
        except (OSError,ValueError) as e:messagebox.showwarning("Protection at sign-in",core.safe_display(str(e)),parent=self.root)
        self.show("Settings")
    def check_app_update(self):
        if self.scan_running or self.update_running or self.install_request:return
        self.release=None;self.staged_installer=None
        self.update_status.set("Checking publisher's signed release channel…");self.update_progress.set("")
        self.cancel=threading.Event();self.update_kind="check"
        self.background_action("App update check",lambda:auto_updates.manual_check(self.cancel),allow_monitor=True);self.show("Updates")
    def download_update(self):
        if os.name=="nt" and core.elevated():
            messagebox.showinfo("Guard update",core.access_description()+"\n\nClose this session and open Guard normally from the Start menu, then check for updates.",parent=self.root);return
        self.refresh_background(force=True)
        if self.staged_installer:
            self.install_staged_update();return
        if not self.release or not self.release.get('available') or self.scan_running or self.update_running or self.install_request:return
        a=self.release['artifact']
        if os.name=="nt" and a['name'].endswith("-Setup.exe"):
            try:updates.windows_update_artifact(self.release)
            except Exception as e:messagebox.showwarning("App update",str(e),parent=self.root);return
            if self.web_proxy or self.web_busy:
                messagebox.showwarning("App update","Stop the local DNS proxy (after changing clients that depend on it) and let any web refresh finish before installing an update.",parent=self.root);return
            detail=f"Download and install Guard {self.release['version']} ({format_bytes(a['size'])}) from the official signed release channel? Guard verifies the download before running the installer, closes during installation and reopens when it is finished. Your settings and quarantine remain in your profile. Keep Microsoft Defender enabled."
            if self.monitor_running:detail+="\n\nBackground protection must stop and exit before installation. Turn it back on after Guard restarts."
            if not messagebox.askyesno("Download and install",detail,parent=self.root):return
            self.install_request=self.release
            if self.monitor_running:
                self.update_progress.set("Stopping background protection safely before download…");self.stop_monitor();self.show("Updates");return
            self.start_windows_download();return
        if self.monitor_running:
            messagebox.showinfo("App update","Stop monitoring before downloading a portable package.",parent=self.root);return
        p=filedialog.askdirectory(parent=self.root,title="Choose a folder for the verified release package")
        if not p:return
        if not messagebox.askyesno("Download signed update",f"Download {a['name']} ({format_bytes(a['size'])}) from the official release channel? Guard verifies the signature and package digest. You install this portable package yourself; no existing files will be overwritten.",parent=self.root):return
        self.cancel=threading.Event();self.update_kind="download";self.update_percent.set(0);self.update_progress.set("Starting verified download…")
        self.background_action("App update download",lambda:updates.verified_download_or_reuse(a,p,self.cancel,release_config.ALLOWED_HOSTS,lambda n,total:self.queue.put(("download_progress",n,total))))
        self.show("Updates")
    def start_windows_download(self):
        if not self.install_request or self.scan_running or self.update_running or self.monitor_running:return
        release=self.install_request
        self.cancel=threading.Event();self.update_kind="download";self.update_percent.set(0);self.update_progress.set("Starting verified installer download…")
        self.background_action("Windows update download",lambda:updates.stage_windows_installer(release,self.cancel,lambda n,total:self.queue.put(("download_progress",n,total))))
        self.show("Updates")
    def install_staged_update(self):
        self.refresh_background(force=True)
        if not self.staged_installer or self.scan_running or self.update_running or self.monitor_running or self.web_proxy or self.web_busy:return False
        path,release=self.staged_installer
        try:
            self.update_progress.set("Verifying installer again and starting update…");self.root.update_idletasks()
            with background.maintenance():updates.launch_windows_installer(path,release)
        except Exception as e:
            self.update_progress.set("Installer did not start. Your existing Guard remains open; retry the verified installer.")
            messagebox.showwarning("App update",str(e),parent=self.root)
            return False
        # The exact verified installer is now running. Leave the user profile alone.
        self.close_ui();return True
    def begin_defender_update(self):
        if self.scan_running or self.update_running or self.monitor_running:
            messagebox.showinfo("Microsoft Defender","Finish or stop the active Guard task before requesting an additional Defender definitions update. Defender updates and real-time protection remain independent under Windows settings.");return
        if not core.verified_elevated():
            self.defender_access_help();return
        if not messagebox.askyesno("Microsoft Defender update","Run the installed Microsoft Defender security intelligence updater? It uses your existing vendor/update policy. Guard will not disable or change Defender settings."):return
        self.cancel=threading.Event();self.update_running=True;self.update_kind="definitions";self.state.set("UPDATING DEFENDER")
        def job():
            ok,detail=core.defender_update(self.cancel);self.queue.put(("action","Defender definition update",ok,detail))
        threading.Thread(target=job,daemon=True).start();self.show("Updates")
    def import_intel(self):
        if self.scan_running or self.update_running or self.monitor_running:return
        p=filedialog.askopenfilename(parent=self.root,title="Choose verified SHA-256 text list",filetypes=[("Hash list","*.txt *.sha256"),("All files","*")])
        if not p:return
        name=simpledialog.askstring("Source name","Name of this source (same name replaces its previous snapshot):",parent=self.root)
        if not name:return
        if not messagebox.askyesno("Import hash indicators","Import only SHA-256 text indicators. Matching files are flagged for review, not confirmed malware. The list will be stored locally. Continue?"):return
        self.background_action("Import intelligence",lambda:f"Imported {intel.import_file(p,name):,} unique indicators into {name}.")
    def update_bazaar(self):
        if self.scan_running or self.update_running or self.monitor_running:return
        if not messagebox.askyesno("MalwareBazaar metadata","Refresh 100 recent public hash records via the official abuse.ch API. No device file or hash is uploaded. An abuse.ch Auth-Key and acceptance of its terms are required. The key is used once and never stored."):return
        key=simpledialog.askstring("abuse.ch Auth-Key","Enter your Auth-Key from abuse.ch (not stored):",show="*",parent=self.root)
        if not key:return
        self.cancel=threading.Event();self.update_kind="intelligence";self.background_action("MalwareBazaar update",lambda:intel.update_bazaar(key,self.cancel));self.show("Intelligence")
    def manage_intel(self):
        if self.scan_running or self.update_running or self.monitor_running:return
        try:rows=intel.sources()
        except Exception as e:messagebox.showerror("Threat intelligence",str(e));return
        if not rows:messagebox.showinfo("Threat intelligence","No locally imported sources. Use Import or Refresh to add one.");return
        popup=tk.Toplevel(self.root);popup.title("Manage threat intelligence");popup.geometry("780x400");popup.configure(bg=BG);popup.transient(self.root);popup.grab_set()
        table=ttk.Treeview(popup,columns=("name","count","updated","provenance"),show="headings",selectmode="browse")
        for col,title,w in (("name","Source",180),("count","Hashes",80),("updated","Updated (UTC)",105),("provenance","Provenance",340)):table.heading(col,text=title);table.column(col,width=w)
        for i,row in enumerate(rows):table.insert("","end",iid=str(i),values=(row['name'],row['count'],row['updated'][:10],row['provenance']))
        table.pack(fill="both",expand=True,padx=14,pady=14)
        def remove():
            ids=table.selection()
            if not ids:return
            name=rows[int(ids[0])]['name']
            if messagebox.askyesno("Remove source",f"Remove only local indicator source {name}? Existing files are unchanged.",parent=popup):
                popup.destroy();self.background_action("Remove intelligence",lambda:(intel.remove_source(name) and f"Removed {name}.") or "Source not present.")
        ttk.Button(popup,text="Remove selected source",command=remove).pack(anchor="w",padx=14,pady=(0,14))
    def probe_engine(self):
        if self.scan_running or self.update_running or self.monitor_running:return
        self.engine_text.set("Checking local malware engine and definitions…")
        threading.Thread(target=lambda:self.queue.put(("engine",core.choose_engine())),daemon=True).start()
    def start(self,mode):
        if self.scan_running or self.update_running or self.monitor_running:
            messagebox.showwarning("Busy","Stop monitoring or wait for the current task to finish.");return
        roots=core.quick_roots() if mode=="quick" else core.full_roots() if mode=="full" else self.selected_roots
        if not roots:messagebox.showwarning("Scan","Select a file or folder.");self.show("Scan");return
        if mode=="full" and not messagebox.askyesno("Full scan","Scan accessible local volumes? This may take a long time. Guard will not request elevation or follow symlinks. Virtual system files and other mounted filesystems are skipped."):return
        self.cancel=threading.Event();self.scan_running=True;self.state.set("SCANNING");self.mode.set(mode);self.counts=core.summary_counter();self.findings={};self.progress_path.set("Starting local inspection…");self.last_summary=None
        privacy=self.privacy.get();keep=self.history_enabled.get();cancel=self.cancel
        def job():
            try:
                with background.maintenance():
                    eng=core.choose_engine();self.queue.put(("engine",eng))
                    def emit(item,c):
                        while not self.closed:
                            try:self.queue.put(("result",item,c),timeout=.2);break
                            except queue.Full:
                                if cancel.is_set():raise core.Cancelled()
                    result=core.scan(roots,eng,cancel,emit,privacy)
                    note=""
                    if keep:
                        try:core.record_history(result)
                        except (OSError,ValueError):note="History could not be saved."
                    self.queue.put(("done",result,note))
            except Exception as e:self.queue.put(("error",f"{type(e).__name__}: {e}"))
        self.worker=threading.Thread(target=job,daemon=True);self.worker.start();self.show("Scan")
    def stats_update(self):
        if self.page=="Scan":self.sync_progress()
        if self.page=="Results" and self.results_stats.winfo_exists():self.results_stats.configure(text=self.stats_string())
    def sync_progress(self):
        if self.page!="Scan":return
        for widget,value in ((self.current,self.progress_path.get()),(self.live,self.stats_string())):
            if widget.cget("text")!=value:widget.configure(text=value)
        for widget,state in ((self.start_button,"disabled" if self.scan_running or self.update_running or self.monitor_running else "normal"),(self.stop_button,"normal" if self.scan_running else "disabled")):
            if str(widget.cget("state"))!=state:widget.configure(state=state)
        if self.scan_running and not self._bar_running:self.bar.start(45);self._bar_running=True
        elif not self.scan_running and self._bar_running:self.bar.stop();self.bar.configure(value=0);self._bar_running=False
    def background_action(self,action,func,allow_monitor=False):
        if self.scan_running or self.update_running or (self.monitor_running and not allow_monitor):return
        self.update_running=True;self.state.set(action.upper())
        def job():
            try:
                if allow_monitor:value=func()
                else:
                    with background.maintenance():value=func()
                self.queue.put(("action",action,True,value))
            except Exception as e:self.queue.put(("action",action,False,str(e)))
        threading.Thread(target=job,daemon=True).start()
    def begin_managed_setup(self):
        self.refresh_background(force=True)
        if self.scan_running or self.update_running or self.monitor_running:return
        if core.elevated():
            messagebox.showinfo("Guard engine",core.access_description()+"\n\nReopen Guard normally to set up its private per-user engine.",parent=self.root);return
        try:pkg=managed_engine.package()
        except ValueError as e:messagebox.showwarning("Malware engine",str(e));return
        detail="Guard will fetch the verified official ClamAV engine ("+format_bytes(pkg["size"])+") if needed, then initialize the official signed malware definitions (additional download and disk space). Everything stays in your Guard data directory. No administrator access, system service or Defender changes. The engine is ready only after definitions load and a harmless scan succeeds."
        if not messagebox.askyesno("Set up Guard malware engine",detail,parent=self.root):return
        self.cancel=threading.Event();self.update_kind="engine";self.update_progress.set("Preparing official engine…")
        self.background_action("Malware engine setup",lambda:managed_engine.setup(self.cancel,lambda text:self.queue.put(("engine_progress",text))))
        self.show("Updates")
    def begin_update(self):
        if self.scan_running or self.update_running or self.monitor_running:return
        if not messagebox.askyesno("Official signature update","Run installed freshclam now? It contacts ClamAV's signature update servers. No local files are uploaded. An active update service may prevent a second updater from running."):return
        self.update_running=True;self.update_kind="definitions";self.cancel=threading.Event();self.state.set("UPDATING SIGNATURES")
        def job():
            try:
                with background.maintenance():ok,detail=core.update_signatures(self.cancel)
                self.queue.put(("action","Signature update",ok,detail))
            except Exception as e:self.queue.put(("action","Signature update",False,str(e)))
        threading.Thread(target=job,daemon=True).start();self.show("Updates")
    def drain(self):
        if self.closed:return
        deadline=time.monotonic()+.012
        next_path=None
        for _ in range(160):
            if time.monotonic()>=deadline:break
            try:q=self.queue.get_nowait()
            except queue.Empty:break
            typ=q[0]
            if typ=="web_feed":
                self.web_busy=False;self.web_status.set(q[1]);self.web_next=time.monotonic()+(3600 if q[1].startswith("Update failed") else 86400)
            elif typ=="engine":
                self.engine=q[1];self.engine_available=bool(self.engine.version);self.engine_text.set(self.engine.name+("  ·  "+self.engine.version if self.engine.version else "  ·  Set up Guard malware engine in Updates"))
                if self.page=="Monitor" and not self.monitor_running:self.show("Monitor")
            elif typ=="defender_status":
                d=q[1];self.defender_available=bool(d.get("available"));self.defender_busy=False;self.defender_next=time.monotonic()+120
                self.defender_text.set(core.defender_status_text(d))
            elif typ=="auto_update":self.auto_update.handle(q[1])
            elif typ=="engine_progress":self.update_progress.set(q[1])
            elif typ=="download_progress":
                done,total=q[1:];self.update_progress.set(f"{format_bytes(done)} of {format_bytes(total)} · {done*100//total}%")
                self.update_percent.set(min(100,max(0,done*100/total)) if total else 0)
            elif typ=="result":
                item,c=q[1:];self.counts=c;next_path=core.safe_display(item.path)
                if item.status in {"detected","review","incomplete","errors","skipped"}:
                    if len(self.findings)<self.log_limit:
                        iid=str(len(self.findings));self.findings[iid]=item
                        if self.page=="Results":self.insert_finding(iid,item)
                    elif item.confirmed:
                        # Keep confirmed detections, dropping a lower priority entry.
                        old=next((k for k,v in self.findings.items() if not v.confirmed),None)
                        if old is not None:
                            self.findings[old]=item
                            if self.page=="Results":
                                self.result_table.delete(old);self.insert_finding(old,item)
            elif typ=="done":
                next_path=None
                self.scan_running=False;self.last_summary=q[1];self.counts=q[1]["counts"]
                self.state.set("CANCELLED" if q[1]["cancelled"] else "SCAN FINISHED");self.progress_path.set(("Scan stopped." if q[1]["cancelled"] else "Scan finished.")+" "+q[2])
                if self.page=="Overview":self.refresh_overview()
                elif self.page in ("Results","Scan"):self.show(self.page)
            elif typ=="error":
                self.scan_running=False;self.update_running=False;self.state.set("ERROR");messagebox.showerror("Guard",q[1]);self.show(self.page)
            elif typ=="action":
                self.update_running=False;self.update_kind="";self.state.set("Ready")
                action,ok,data=q[1:]
                if action=="App update check":
                    if ok:
                        self.release=data;self.update_status.set(f"Version {data['version']} available · Publisher signature verified" if data['available'] else f"Version {data['version']} · Up to date (signature verified)")
                    else:self.update_status.set(str(data));self.release=None
                elif action=="Local indicator lookup":
                    if self.page=="Intelligence" and hasattr(self,"indicator_result") and self.indicator_input.get().strip()==self.indicator_request:self.indicator_result.set(data if ok else "Lookup unavailable: "+str(data))
                elif action=="Windows update download":
                    release=self.install_request;self.install_request=None
                    if ok and release:
                        self.staged_installer=(data,release)
                        if self.install_staged_update():return
                    else:
                        self.update_percent.set(0);self.update_progress.set("Download incomplete — no verified installer started")
                        messagebox.showwarning(action,str(data),parent=self.root)
                elif action=="App update download":
                    if ok:
                        self.update_percent.set(100);self.update_progress.set("Verified download complete")
                        install="Close Guard, then run the verified Setup EXE to install the new version." if str(data).lower().endswith(".exe") else "Stop background protection, close Guard, extract the package and launch the new version."
                        messagebox.showinfo(action,f"Downloaded and verified:\n{data}\n\n{install} Existing installation has not been changed.")
                    else:self.update_percent.set(0);self.update_progress.set("Download incomplete — no verified package saved");messagebox.showwarning(action,str(data))
                elif ok:
                    if action=="Defender custom scan":
                        messagebox.showinfo(action,data["result"]+"\n"+data["note"]+"\n"+data["output"][-1300:])
                    else:messagebox.showinfo(action,data if isinstance(data,str) else core.safe_display(data.get("original","")))
                else:messagebox.showwarning(action,str(data))
                if action in ("App update check","Windows update download","App update download","Local indicator lookup"):self.refresh_update_controls()
                elif self.page in ("Updates","Intelligence","Quarantine","Results") and action not in ("Signature update","Malware engine setup","Defender definition update"):self.show(self.page)
                if action in ("Import intelligence","Remove intelligence","MalwareBazaar update"):self.metadata_refresh()
                if action in ("Signature update","Malware engine setup"):self.probe_engine()
                if action=="Defender definition update":self.refresh_defender_status()
        if next_path is not None and self.scan_running and self.progress_path.get()!=next_path:self.progress_path.set(next_path)
        now=time.monotonic()
        if self.scan_running and now>=self._stats_next:
            self.stats_update();self._stats_next=now+.25
        self.refresh_background()
        now=time.monotonic()
        feed=self._feed_load.take()
        if feed is not None:self.web_loading=False
        meta=self._metadata_poll.take()
        if meta is not None:
            if meta[0]:
                history,overview,title,details,review=meta[1]
                self.cached_history_summary=history;self.cached_intel_text=overview
            else:
                self.cached_intel_text=title="Local indicators unavailable";details="";review="Reviewed knowledge unavailable"
            for variable,value in ((self.intel_update_title,title),(self.intel_update_details,details),(self.reviewed_summary_text,review+" · Local only; never auto-purge.")):
                if variable.get()!=value:variable.set(value)
        if now>=self._metadata_next:
            def metadata():
                from . import reviewed_intel
                history=core.read_history()
                try:
                    rows=intel.sources();total=sum(i["count"] for i in rows)
                    overview=f"{len(rows)} local sources · {total:,} SHA-256 source entries"
                    title=f"{len(rows)} active local sources • {total:,} SHA-256 source entries"
                    lines=[f"{row['name']}  · {row['count']:,} hashes  · {row['updated'][:10]}" for row in rows[:3]]
                    if len(rows)>3:lines.append(f"+ {len(rows)-3} more source(s)")
                    details="\n".join(lines)
                except Exception:overview=title="Indicator database unavailable";details=""
                try:
                    count=reviewed_intel.counts()
                    review=f"{count['local']:,} reviewed hashes · {count['imported']:,} imported claims"
                except Exception:review="Reviewed knowledge unavailable"
                return (history[-1] if history else None,overview,title,details,review)
            if self._metadata_poll.request(metadata):self._metadata_next=now+30
        self.refresh_overview();self.refresh_web_status();self.auto_update.tick();self.refresh_update_controls()
        if os.name=="nt" and time.monotonic()>=self.defender_next:self.refresh_defender_status()
        if not self.closed:self.root.after(20 if not self.queue.empty() else 100,self.drain)
    def metadata_refresh(self):
        self._metadata_poll.invalidate()
        self._metadata_next=0.
    def close_ui(self):
        # The detached protection worker is deliberately not cancelled.
        # Cancel Tk callbacks before destroying this interpreter, so an update
        # handoff or a reopen does not retain stale scheduled callbacks.
        self.closed=True
        if hasattr(self,"auto_update"):
            self.auto_update.stop.set();self.auto_update.wake.set()
        if hasattr(self,"_process_session"):self._process_session.cancel.set()
        try:
            for job in self.root.tk.splitlist(self.root.tk.call("after","info")):
                try:self.root.after_cancel(job)
                except tk.TclError:pass
        except tk.TclError:pass
        self.root.destroy()
    def on_close(self):
        if self.install_request:
            messagebox.showinfo("Guard update","Wait for background protection to stop and the approved update to start.",parent=self.root);return
        if self.web_proxy:
            messagebox.showinfo("Local DNS proxy still active","The optional DNS-over-TLS proxy is a separate foreground session. Reconfigure every client using it, then use Stop proxy in Web protection before closing this window. Background file monitoring can continue independently.",parent=self.root)
            return
        if self.web_busy:
            messagebox.showinfo("Web protection","Wait until the current local warning-list refresh finishes.",parent=self.root)
            return
        if self.scan_running or self.update_running:
            if not messagebox.askyesno("Stop Guard","Stop the current operation and close Guard?"):return
            self.cancel.set()
            messagebox.showinfo("Guard","Stopping. Wait until the current operation finishes, then close Guard.")
            return
        # The explicitly started worker owns its own lifetime lock and continues.
        self.close_ui()
def launch():
    root=tk.Tk();GuardApp(root);root.mainloop()
