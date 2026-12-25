"""Actual native UI widget interaction with harmless synthetic metadata."""
import os, tempfile, time, unittest
try:import tkinter as tk
except ImportError:tk=None
from pathlib import Path
from unittest.mock import patch
from guard import core, process_activity as pa

class ProcessPageTests(unittest.TestCase):
    @unittest.skipIf(tk is None,"Tk unavailable")
    def test_native_page_refresh_and_selected_hash(self):
        from guard import process_page
        from guard.gui import GuardApp
        try:root=tk.Tk()
        except tk.TclError:self.skipTest('Native Tk display unavailable')
        tmp=tempfile.TemporaryDirectory()
        try:
            with patch.object(core,'STATE',Path(tmp.name)/'state'), patch.object(Path,'home',return_value=Path(tmp.name)),patch.object(core,'choose_engine',return_value=core.Engine()),patch('guard.process_page.messagebox.showinfo',side_effect=AssertionError('Unexpected process UI modal')),patch('guard.gui.messagebox.showwarning',side_effect=AssertionError('Unexpected Guard warning')):
                app=GuardApp(root)
                # Independent page helper is also the integrated navigation target.
                app.page='Processes'
                for child in app.body.winfo_children():child.destroy()
                process_page.show(app)
                view=app._process_session.view
                row=pa.Process(10,1,'qa-fixture', '100',str(Path(tmp.name)/'fixture.bin'),1.,1000)
                snap=pa.Snapshot(time.monotonic(),(row,),False)
                def settle(predicate):
                    deadline=time.monotonic()+3
                    while not predicate() and time.monotonic()<deadline:root.update();time.sleep(.02)
                    self.assertTrue(predicate())
                with patch.object(pa,'snapshot',return_value=snap):
                    view.refresh.invoke()
                    settle(lambda: not app._process_session.busy)
                self.assertEqual(view.table.get_children(),('10',))
                view.table.selection_set('10');view.row_changed()
                self.assertIn('qa-fixture',view.detail.get())
                result=pa.Assessment('Reported hash match (review)','a'*64,17,('Harmless synthetic indicator',))
                with patch.object(pa,'inspect_image',return_value=result),patch.object(process_page.messagebox,'askyesno',return_value=True):
                    view.inspect.invoke()
                    settle(lambda: not app._process_session.busy)
                self.assertIn('Reported hash match',view.assessment.get())
                self.assertIn('a'*64,view.assessment.get())
                # A PID reused by another process must invalidate selection and
                # any previously measured digest rather than attach it to the new PID.
                other=pa.Process(10,1,'different', '200',row.image,1.,1000)
                with patch.object(pa,'snapshot',return_value=pa.Snapshot(time.monotonic(),(other,),False)):
                    view.refresh.invoke()
                    settle(lambda: not app._process_session.busy)
                self.assertFalse(view.table.selection())
                self.assertEqual(str(view.review.cget('state')),'disabled')
        finally:
            root.destroy();tmp.cleanup()

if __name__=='__main__':unittest.main()
