"""Native window sharing the exact CLI engine, following the Win9x app workflow."""
from pathlib import Path
import datetime,queue,re,subprocess,sys,threading,tkinter as tk
from tkinter import ttk,filedialog,messagebox
from .engine import editions,edition_info,default_destinations

class Application:
    def __init__(self,root,app,defaults=None):
        self.root=root;self.app=Path(app);self.running=False;self.events=queue.Queue();self.defaults=defaults or {}
        root.title('WindowsNT4On386 — Creador de ISO');root.geometry('930x720');root.minsize(790,630)
        frame=ttk.Frame(root,padding=20);frame.pack(fill='both',expand=True);frame.columnconfigure(1,weight=1);frame.rowconfigure(10,weight=1)
        ttk.Label(frame,text='Windows NT 4.0 en el 386',font=('Segoe UI',21,'bold')).grid(row=0,column=0,columnspan=3,sticky='w')
        ttk.Label(frame,text='Creador de ISO · Ediciones y estado de validación',font=('Segoe UI',11)).grid(row=1,column=0,columnspan=3,sticky='w',pady=(3,15))
        self.editions=editions(self.app);self.names={r['display_name']:r['id']for r in self.editions}
        initial=edition_info(self.app,self.defaults.get('edition')or'workstation')
        self.edition=tk.StringVar(value=initial['display_name'])
        ttk.Label(frame,text='Edición de Windows NT 4.0').grid(row=2,column=0,sticky='w',pady=7)
        self.selector=ttk.Combobox(frame,textvariable=self.edition,values=list(self.names),state='readonly')
        self.selector.grid(row=2,column=1,columnspan=2,sticky='ew',padx=(10,0));self.selector.bind('<<ComboboxSelected>>',self.selected)
        self.values={};self.controls=[self.selector]
        fields=[('source','ISO original compatible','source'),('work','Trabajo (automático; modificable)','work'),('output','Salida (automática; modificable)','output')]
        for row,(key,label,kind)in enumerate(fields,3):
            ttk.Label(frame,text=label).grid(row=row,column=0,sticky='w',pady=7)
            self.values[key]=tk.StringVar(value=self.defaults.get(key)or'')
            entry=ttk.Entry(frame,textvariable=self.values[key]);entry.grid(row=row,column=1,sticky='ew',padx=10)
            button=ttk.Button(frame,text='Elegir…',command=lambda k=key,t=kind:self.browse(k,t));button.grid(row=row,column=2)
            self.controls.extend([entry,button])
        ttk.Label(frame,text='Parche integrado · Solo necesitas elegir la ISO original.',wraplength=860).grid(row=6,column=0,columnspan=3,sticky='w',pady=(10,2))
        self.edition_status=ttk.Label(frame,text='',font=('Segoe UI',10,'bold'),wraplength=860);self.edition_status.grid(row=7,column=0,columnspan=3,sticky='w',pady=(6,4))
        self.note=ttk.Label(frame,text='',wraplength=860);self.note.grid(row=8,column=0,columnspan=3,sticky='w',pady=(0,10))
        self.progress=ttk.Progressbar(frame,mode='indeterminate');self.progress.grid(row=9,column=0,columnspan=3,sticky='ew',pady=(0,8))
        self.log=tk.Text(frame,height=15,wrap='word',state='disabled');self.log.grid(row=10,column=0,columnspan=3,sticky='nsew')
        actions=ttk.Frame(frame);actions.grid(row=11,column=0,columnspan=3,sticky='ew',pady=(15,0));actions.columnconfigure(0,weight=1)
        self.status=ttk.Label(actions,text='Listo · Los archivos de entrada se conservan');self.status.grid(row=0,column=0,sticky='w')
        self.verify_button=ttk.Button(actions,text='Verificar ISO…',command=self.verify);self.verify_button.grid(row=0,column=1,padx=8)
        self.button=ttk.Button(actions,text='Crear ISO',command=self.build);self.button.grid(row=0,column=2)
        self.selected();root.protocol('WM_DELETE_WINDOW',self.close);self.timer=root.after(100,self.pump)
    def selection(self):return edition_info(self.app,self.names[self.edition.get()])
    def available(self):return self.selection()['state']=='image-build-verified'
    def selected(self,event=None):
        info=self.selection();self.edition_status.configure(text=info['status_text']);self.note.configure(text=info['note'])
        state='normal'if self.available()and not self.running else'disabled'
        self.button.configure(state=state);self.verify_button.configure(state=state)
        self.status.configure(text='Listo · Los archivos de entrada se conservan'if self.available()else'Esta edición todavía no tiene un perfil validado')
    def browse(self,key,kind):
        if kind=='source':path=filedialog.askopenfilename(title='ISO original de NT4',filetypes=[('ISO','*.iso'),('Todos','*.*')])
        elif kind=='work':
            parent=filedialog.askdirectory(title='Elige la carpeta padre del nuevo trabajo')
            name='NT4-ISO-build-'+datetime.datetime.now().strftime('%Y%m%d-%H%M%S');path=str(Path(parent)/name)if parent else''
        else:path=filedialog.asksaveasfilename(title='Nueva ISO de salida',defaultextension='.iso',filetypes=[('ISO','*.iso')])
        if path:
            self.values[key].set(path)
            if key=='source':self.ensure_destinations()
    def ensure_destinations(self):
        if not self.values['work'].get().strip()or not self.values['output'].get().strip():
            work,output=default_destinations()
            if not self.values['work'].get().strip():self.values['work'].set(work)
            if not self.values['output'].get().strip():self.values['output'].set(output)
    def executable(self):
        p=Path(sys.executable)
        return str(p.with_name('python.exe'))if p.name.lower()=='pythonw.exe'else str(p)
    def prefix(self):
        if getattr(sys,'frozen',False):return [self.executable()]
        return [self.executable(),'-u','-X','utf8','-B',str(self.app/'build_iso.py')]
    def command(self):
        if not self.available():raise ValueError(self.selection()['display_name']+': pendiente de medios y validación.')
        if not self.values['source'].get().strip():raise ValueError('Selecciona la ISO original.')
        self.ensure_destinations();require=['source','work','output']
        command=self.prefix()+['--edition',self.selection()['id']]
        for k in require:command.extend(['--'+k,self.values[k].get().strip()])
        return command
    def build(self):
        if self.running:return
        try:command=self.command()
        except ValueError as e:messagebox.showerror('Faltan datos',str(e));return
        self.launch(command,'build')
    def verify(self):
        if self.running:return
        if not self.available():messagebox.showinfo('Edición pendiente','Esta edición necesita medios y un perfil validado.');return
        path=filedialog.askopenfilename(title='Verificar una ISO v25',filetypes=[('ISO','*.iso')])
        if path:self.launch(self.prefix()+['--edition',self.selection()['id'],'--verify',path],'verify')
    def launch(self,command,action):
        self.action=action;self.running=True;self.button.configure(state='disabled');self.verify_button.configure(state='disabled')
        for w in self.controls:w.configure(state='disabled')
        self.status.configure(text='Comprobando entradas…'if action=='build'else'Verificando ISO…');self.progress.configure(mode='indeterminate',value=0);self.progress.start(12)
        threading.Thread(target=self.worker,args=(command,),daemon=True).start()
    def worker(self,command):
        try:
            if getattr(sys,'frozen',False):
                from .cli import execute
                code=execute(self.app,command[1:],emit=lambda line:self.events.put(str(line)+'\n'))
                self.events.put(('done',code));return
            with subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding='utf8',errors='replace',creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))as p:
                for line in p.stdout:self.events.put(line)
                self.events.put(('done',p.wait()))
        except Exception as e:self.events.put(str(e)+'\n');self.events.put(('done',1))
    def pump(self):
        try:
            while True:
                item=self.events.get_nowait()
                if isinstance(item,tuple):
                    self.running=False;self.progress.stop()
                    for w in self.controls:w.configure(state='readonly'if w is self.selector else'normal')
                    state='normal'if self.available()else'disabled';self.button.configure(state=state);self.verify_button.configure(state=state)
                    message=('ISO creada y verificada'if self.action=='build'else'ISO verificada')if item[1]==0 else'No se completó; revisa el registro y conserva el trabajo'
                    self.status.configure(text=message)
                    if item[1]==0:self.progress.configure(mode='determinate',value=100)
                else:
                    self.log.configure(state='normal');self.log.insert('end',item);self.log.see('end');self.log.configure(state='disabled')
                    match=re.search(r'ISO write: (\d+)%',item)
                    if match:self.progress.stop();self.progress.configure(mode='determinate',value=int(match[1]));self.status.configure(text='Creando ISO: '+match[1]+'%')
                    elif 'Releyendo'in item:self.progress.configure(mode='indeterminate');self.progress.start(12);self.status.configure(text='Releyendo y verificando la ISO…')
        except queue.Empty:pass
        self.timer=self.root.after(100,self.pump)
    def close(self):
        if self.running:messagebox.showinfo('Trabajo activo','Espera a que termine. La aplicación conserva registros y cualquier salida parcial.');return
        self.root.after_cancel(self.timer);self.root.destroy()

def start(app,defaults=None):
    root=tk.Tk();Application(root,app,defaults);root.mainloop()
