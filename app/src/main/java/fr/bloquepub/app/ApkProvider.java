package fr.bloquepub.app;
import android.content.*;
import android.database.*;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;
import java.io.*;
public final class ApkProvider extends ContentProvider {
    private static final String BASE="content://"+BuildConfig.APPLICATION_ID+".apk";
    static final Uri LEGACY_URI=Uri.parse(BASE+"/BloquePub.apk");
    static Uri uri(UpdatePolicy.Release r){return Uri.parse(BASE+r.installPath());}
    @Override public boolean onCreate(){return true;}
    @Override public String getType(Uri u){return Updates.offered(getContext(),u)!=null?"application/vnd.android.package-archive":null;}
    @Override public ParcelFileDescriptor openFile(Uri u,String mode)throws FileNotFoundException{if(!"r".equals(mode))throw new FileNotFoundException();return Updates.openVerified(getContext(),u);}
    @Override public Cursor query(Uri u,String[] p,String s,String[] a,String sort){
        UpdatePolicy.Release r=Updates.offered(getContext(),u);if(r==null)return null;
        if(p==null)p=new String[]{OpenableColumns.DISPLAY_NAME,OpenableColumns.SIZE};MatrixCursor c=new MatrixCursor(p);Object[] row=new Object[p.length];
        for(int i=0;i<p.length;i++){if(p[i].equals(OpenableColumns.DISPLAY_NAME))row[i]="pépouz.apk";if(p[i].equals(OpenableColumns.SIZE))row[i]=r.size;}c.addRow(row);return c;
    }
    @Override public Uri insert(Uri u,ContentValues v){throw new UnsupportedOperationException();}
    @Override public int update(Uri u,ContentValues v,String s,String[] a){throw new UnsupportedOperationException();}
    @Override public int delete(Uri u,String s,String[] a){throw new UnsupportedOperationException();}
}
