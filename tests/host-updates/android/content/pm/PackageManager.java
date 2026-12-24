package android.content.pm;
public class PackageManager {
    public static final int GET_SIGNING_CERTIFICATES=0x08000000, GET_SIGNATURES=0x40;
    public PackageInfo current, archive;
    public int archiveReads, lastFlags;
    public PackageInfo getPackageInfo(String pkg,int flags){return current;}
    public PackageInfo getPackageArchiveInfo(String path,int flags){archiveReads++;lastFlags=flags;return archive;}
}
