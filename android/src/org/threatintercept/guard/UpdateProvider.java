package org.threatintercept.guard;
import android.content.*;import android.database.*;import android.net.Uri;import android.os.ParcelFileDescriptor;import android.provider.OpenableColumns;import java.io.*;
public final class UpdateProvider extends ContentProvider {
 public boolean onCreate(){return true;} private File f(Uri u)throws FileNotFoundException{String path=u.getPath();if(path==null||!path.startsWith("/")||!StagedUpdate.NAME.matcher(path.substring(1)).matches()||getContext()==null)throw new FileNotFoundException();File f=new File(getContext().getCacheDir(),path.substring(1));if(!f.isFile()||java.nio.file.Files.isSymbolicLink(f.toPath()))throw new FileNotFoundException();return f;}
 public ParcelFileDescriptor openFile(Uri u,String mode)throws FileNotFoundException{if(!"r".equals(mode))throw new FileNotFoundException();return ParcelFileDescriptor.open(f(u),ParcelFileDescriptor.MODE_READ_ONLY);}
 public String getType(Uri u){return "application/vnd.android.package-archive";}
 public Cursor query(Uri u,String[] p,String s,String[] a,String sort){String[] columns=p==null?new String[]{OpenableColumns.DISPLAY_NAME,OpenableColumns.SIZE}:p;MatrixCursor c=new MatrixCursor(columns);try{File file=f(u);Object[] row=new Object[columns.length];for(int i=0;i<columns.length;i++)row[i]=columns[i].equals(OpenableColumns.SIZE)?file.length():columns[i].equals(OpenableColumns.DISPLAY_NAME)?"ThreatIntercept-Guard-update.apk":null;c.addRow(row);}catch(Exception ignored){}return c;}
 public Uri insert(Uri u,ContentValues v){throw new UnsupportedOperationException();}public int delete(Uri u,String s,String[] a){throw new UnsupportedOperationException();}public int update(Uri u,ContentValues v,String s,String[] a){throw new UnsupportedOperationException();}
}
