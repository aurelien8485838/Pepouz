package fr.pepouz.app;

import android.app.Dialog;
import android.app.NotificationManager;
import android.content.*;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.*;
import android.provider.Settings;
import android.view.*;
import android.widget.*;
import java.util.List;

/** The three main pages and the pages nested under Settings. Presentation and explicit commands only. */
public final class MainActivity extends SecurityDiagnosticActivity {
    private static final String SUPPORT_EMAIL="pepouz.app@gmail.com";
    // The tip link lives on this site: it can change without a new version of the application.
    private static final String SITE="https://www.ledepanneurnumerique.fr/pepouz/";
    private static final SecurityChoiceCommand SECURITY_COMMAND=new SecurityChoiceCommand();
    // Its own command: a failure here says nothing about the two main protections.
    private static final SecurityChoiceCommand REINFORCED_COMMAND=new SecurityChoiceCommand();
    // Life of the face on Home: irregular, and calm again after a minute without a touch.
    private static final long REST_MIN_MS=3000L,REST_SPREAD_MS=5000L,LIVELY_MS=60_000L;
    /** Raised by hand with the sentences of "Quoi de neuf ?". */
    private static final int NEWS=1;

    private final Handler h=new Handler(Looper.getMainLooper());
    private boolean resumed,started,checkingInstall,diagnosticBusy,notificationsAllowed,newsDue;
    private long fastUntil,appsRequest,installRequest,diagnosticRequest,nextMove,lastTouch;
    private long startRequestedUntil;
    private int displayedAction=R.string.enable_protection;
    private MainTab selectedTab;
    private Dialog sheet,welcomeDialog;

    // Frame
    private FrameLayout host,footer;
    private LinearLayout navigationBar;
    private final Button[] mainNav=new Button[3];
    private final ScrollView[] pages=new ScrollView[MainTab.values().length];
    private final java.util.Map<MainTab,FaceView> peeks=new java.util.EnumMap<>(MainTab.class);
    private VisageLook look,shownLook;
    private android.animation.ValueAnimator ground;
    private int shownGround;
    private float pauseShare;
    private FaceTravel travel;
    // Home
    private FaceView face;
    private TextView brand,status,statusDetail,homeCountLabel,exceptionStatus;
    private AdaptiveCounterView homeAdvertisingCount;
    private Button toggle,install;
    private LinearLayout counterRow,homeBar;
    // Activity
    private AdaptiveCounterView dayCount;
    private TextView dayLabel,lifetimeCount,lifetimeAdvertisingWarning;
    private WeekView week;
    private int pickedDay=DayCounts.DAYS-1;
    private long shownDay=Long.MIN_VALUE,lastAdvertisingCount=Long.MIN_VALUE;
    // Settings and its pages
    private Switch settingsAds,settingsReinforced,settingsThreats,settingsMotion;
    private TextView settingsAdsStatus,settingsReinforcedStatus,settingsThreatsStatus,settingsMotionStatus,details,appExclusionStatus;
    private Button updateRow,exceptionsRow;
    private LinearLayout securityRows,permissionRows,noticeRows,allowedRows,excludedRows;

    private final Runnable tick=new Runnable(){public void run(){
        if(!resumed)return;
        render();
        // The existing refresh carries the life of the face: no timer of its own, nothing while the page is hidden.
        long now=SystemClock.elapsedRealtime();
        if(selectedTab==MainTab.HOME&&now>=nextMove){
            if(now-lastTouch<LIVELY_MS)face.live((float)Math.random());
            // Asleep, one breath follows the other after a short silence.
            nextMove=now+(look==VisageLook.PAUSED?FaceView.DOZE_MS+800L:REST_MIN_MS)+(long)((look==VisageLook.PAUSED?1500L:REST_SPREAD_MS)*Math.random());
        }
        if(newsDue&&selectedTab==MainTab.HOME&&travel==null)showNews();
        long wait=UiRefresh.interval(DnsVpn.active,DnsVpn.recovering||DnsVpn.tcpHealth.state()==TcpHealth.State.STARTING||now<fastUntil);
        // The next movement falls at its own moment, not on the beat of the refresh.
        if(selectedTab==MainTab.HOME&&now-lastTouch<LIVELY_MS)wait=Math.min(wait,Math.max(50L,nextMove-now));
        h.postDelayed(this,wait);
    }};
    private void refreshSoon(){fastUntil=SystemClock.elapsedRealtime()+5000;if(resumed){h.removeCallbacks(tick);h.post(tick);}}
    private static void setIfChanged(TextView v,CharSequence value){if(!android.text.TextUtils.equals(v.getText(),value))v.setText(value);}
    private void setIfChanged(TextView v,int resource){setIfChanged(v,getText(resource));}
    private static void show(View view,boolean visible){
        int wanted=visible?View.VISIBLE:View.GONE;if(view.getVisibility()!=wanted)view.setVisibility(wanted);
    }
    private boolean usable(){return resumed&&!isFinishing()&&!isDestroyed();}
    private void toast(int message){Toast.makeText(this,message,Toast.LENGTH_LONG).show();}
    private int dp(int x){return BrandUi.dp(this,x);}
    private TextView words(CharSequence s,int size){return BrandUi.text(this,s,size,Gravity.START);}
    private void bold(TextView v){v.setTypeface(BrandUi.font(this,true));}
    private TextView paragraph(LinearLayout parent,int resource){
        TextView v=words(getText(resource),18);v.setLineSpacing(0,1.12f);parent.addView(v,spaced(8));return v;
    }
    private TextView note(LinearLayout parent,int resource){
        TextView v=words(getText(resource),16);v.setLineSpacing(0,1.1f);v.setTextColor(getColor(R.color.pepouz_onsurfacevariant));parent.addView(v,spaced(12));return v;
    }
    private TextView warning(LinearLayout parent){
        TextView v=words("",16);v.setTextColor(getColor(R.color.pepouz_error));
        v.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);v.setVisibility(View.GONE);parent.addView(v);return v;
    }
    private LinearLayout.LayoutParams spaced(int above){
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2);lp.topMargin=dp(above);return lp;
    }
    private Button row(LinearLayout parent,int label,Runnable action){return BrandUi.button(parent,getString(label),action,R.drawable.ic_pepouz_chevron,false);}
    private Button pill(LinearLayout parent,int label,Runnable action){return BrandUi.button(parent,getString(label),action,0,false);}
    private Button primary(LinearLayout parent,int label,Runnable action){return BrandUi.button(parent,getString(label),action,0,true);}
    private void ask(int title,CharSequence message,View body,int yes,Runnable accept,int no,Runnable refuse){
        if(!usable()||sheet!=null&&sheet.isShowing())return;
        sheet=Sheet.show(this,getText(title),message,body,yes,accept==null?null:()->{if(!isFinishing()&&!isDestroyed())accept.run();},no,refuse==null?null:()->{if(!isFinishing()&&!isDestroyed())refuse.run();});
    }

    // ---- Life cycle
    // Pépouz’ has no options menu. On Android 10, the Menu key would otherwise put an empty, invisible one in front of the page.
    @Override public boolean onCreateOptionsMenu(android.view.Menu menu){return false;}
    @Override public void onCreate(Bundle b){
        // The system owns the starting window. Restore the normal theme before inflating UI.
        setTheme(R.style.AppTheme);super.onCreate(b);
        if(Build.VERSION.SDK_INT>=33)setRecentsScreenshotEnabled(false);
        Notifications.channels(this);forgetOldWording();RefreshJob.schedule(this);Updates.cleanupAsync(this);
        LinearLayout root=new LinearLayout(this);root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(getColor(R.color.pepouz_background));
        host=new FrameLayout(this);root.addView(host,new LinearLayout.LayoutParams(-1,0,1f));
        footer=new FrameLayout(this);footer.setPadding(BrandUi.side(this),0,BrandUi.side(this),dp(8));footer.setVisibility(View.GONE);root.addView(footer,new LinearLayout.LayoutParams(-1,-2));
        // The main action never scrolls away, even on a small phone with very large text.
        homeBar=new LinearLayout(this);homeBar.setOrientation(LinearLayout.VERTICAL);homeBar.setVisibility(View.GONE);
        homeBar.setPadding(BrandUi.side(this),0,BrandUi.side(this),dp(BrandUi.shortScreen(this)?8:24));root.addView(homeBar,new LinearLayout.LayoutParams(-1,-2));
        setContentView(root);
        buildBottomNavigation(root);
        buildHome(page(MainTab.HOME));
        Object retained=getLastNonConfigurationInstance();
        if(retained instanceof ExceptionInput.EditorTransfer)retainedSites=((ExceptionInput.EditorTransfer)retained).take();
        selectTab(MainTab.restore(b==null?null:b.getString("main_tab")));
        if(b==null&&selectedTab==MainTab.HOME&&welcomeSeen()&&UiMotion.possible(this))openFromIcon();
    }
    /** The icon shown by Android becomes the face of the page. Nothing waits for it: the page is already there. */
    private void openFromIcon(){
        FaceTravel opening=new FaceTravel(this,face,true,()->shownGround);
        if(Build.VERSION.SDK_INT<31){beginOpening(opening,null);return;}
        // The still icon is already in place underneath. If Android never hands its own over, the movement starts alone.
        opening.hold();beginOpening(opening,()->opening.postDelayed(opening::release,UiMotion.HANDOVER_MS));
        getSplashScreen().setOnExitAnimationListener(splash->{
            View icon=splash.getIconView();
            if(icon!=null&&icon.getWidth()!=0){int[] at=new int[2];icon.getLocationInWindow(at);opening.release(at,icon.getWidth());}
            else opening.release();
            splash.remove();
        });
    }
    private void beginOpening(FaceTravel opening,Runnable begun){
        travel=opening;face.away(true);
        ((ViewGroup)findViewById(android.R.id.content)).addView(opening,new ViewGroup.LayoutParams(-1,-1));
        final int launch=getColor(R.color.pepouz_primary);final android.animation.ArgbEvaluator mix=new android.animation.ArgbEvaluator();
        opening.start(UiMotion.OPEN_MS,t->{int bar=(Integer)mix.evaluate(UiMotion.clamp((t-0.55f)/0.2f),launch,shownGround);paintBars(bar,bar);},begun,()->{
            if(travel==opening)travel=null;
            face.away(false);refreshBottomNavigation();face.cheer();
        });
    }
    /** Interrupts any movement and puts every view in its final place. */
    private void endTravel(){FaceTravel moving=travel;travel=null;if(moving!=null)moving.finish();}
    /** Status sentences written by an older version are replaced at the next check. */
    private void forgetOldWording(){
        SharedPreferences prefs=getSharedPreferences("bp",0);
        // Also true of "new version ready", once that version is the one running.
        if(prefs.getInt("wording",0)==BuildConfig.VERSION_CODE)return;
        prefs.edit().putInt("wording",BuildConfig.VERSION_CODE).remove("refresh_status").remove("filter_status").remove("apk_status").apply();
    }
    @Override protected void onSaveInstanceState(Bundle out){super.onSaveInstanceState(out);out.putString("main_tab",selectedTab.name());}
    @Override public Object onRetainNonConfigurationInstance(){
        // Unsaved sites stay in memory across a rotation; they are never written to a Bundle.
        return isChangingConfigurations()&&selectedTab==MainTab.SITES&&sitesTyping()?new ExceptionInput.EditorTransfer(sitesSnapshot()):null;
    }
    @Override protected void onStart(){super.onStart();started=true;render();}
    @Override protected void onResume(){super.onResume();resumed=true;
        // The protection was left on but Android ended it: put it back. A recorded failure keeps its "retry" button.
        if((AutoStart.hasPause(this)||getSharedPreferences("bp",0).getString("vpn_error","").isEmpty())&&AutoStart.restore(this))
            startRequestedUntil=SystemClock.elapsedRealtime()+4000;
        NotificationManager notifications=getSystemService(NotificationManager.class);
        boolean allowed=notifications!=null&&notifications.areNotificationsEnabled();
        if(allowed&&!notificationsAllowed)DnsVpn.showNotificationAgain();
        notificationsAllowed=allowed;
        lastTouch=SystemClock.elapsedRealtime();nextMove=lastTouch+REST_MIN_MS;
        newsDue=welcomeSeen()&&getSharedPreferences("bp",0).getInt("news",0)<NEWS;refreshSoon();
        if(selectedTab==MainTab.SECURITY)fillSecurity();
        // A list still loading when the page was left is discarded: ask for it again, never wait forever.
        if(selectedTab==MainTab.APPS&&appChoices==null||selectedTab==MainTab.EXCEPTIONS)loadApps();
        if(selectedTab==MainTab.PERMISSIONS&&permissionRows.getChildCount()<=1)visiblePermissions();
        showWelcome(true);
    }
    @Override protected void onPause(){resumed=false;appsRequest++;installRequest++;diagnosticRequest++;h.removeCallbacks(tick);
        for(ScrollView page:pages)if(page!=null)UiMotion.reset(page);
        stopMotion();super.onPause();}
    @Override public void onUserInteraction(){super.onUserInteraction();lastTouch=SystemClock.elapsedRealtime();}
    @Override protected void onStop(){started=false;super.onStop();}
    @Override protected void onDestroy(){
        if(welcomeDialog!=null)welcomeDialog.dismiss();
        if(sheet!=null)sheet.dismiss();
        super.onDestroy();
    }
    @Override protected void onActivityResult(int request,int code,Intent data){
        super.onActivityResult(request,code,data);
        if(request==10&&code==RESULT_OK&&!isFinishing()&&!isDestroyed()&&!DnsVpn.active&&!DnsVpn.recovering)startVpn();
    }

    // ---- Pages and navigation
    private ScrollView scroll(MainTab tab){return pages[tab.ordinal()];}
    private int titleOf(MainTab tab){
        switch(tab){
            case HOME:return R.string.ui_tab_home;
            case ACTIVITY:return R.string.ui_tab_activity;
            case SITES:return R.string.ui_domains;
            case APPS:return R.string.ui_apps;
            case SECURITY:return R.string.ui_home_security;
            case PERMISSIONS:return R.string.ui_security_apps_title;
            case HELP:return R.string.support_title;
            case BATTERY:return R.string.battery_title;
            case SUPPORT:return R.string.tip_title;
            case ABOUT:return R.string.ui_settings_about_title;
            case DATA:return R.string.ui_settings_privacy_title;
            case LIMITS:return R.string.limits_title;
            case SOURCES:return R.string.about_sources;
            case EXCEPTIONS:return R.string.ui_exceptions;
            case HOW:return R.string.how_title;
            case NOTICES:return R.string.about_notices;
            default:return R.string.ui_tab_settings;
        }
    }
    private LinearLayout page(MainTab tab){
        ScrollView scroll=new BrandUi.Page(this,tab==MainTab.HOME);
        LinearLayout content=BrandUi.content(scroll);
        scroll.setId(tab==MainTab.HOME?R.id.ui_scroll:tab==MainTab.ACTIVITY?R.id.ui_scroll_activity:tab==MainTab.SETTINGS?R.id.ui_scroll_settings:View.NO_ID);
        if(Build.VERSION.SDK_INT>=28)scroll.setAccessibilityPaneTitle(getText(titleOf(tab)));
        if(tab!=MainTab.HOME){
            FaceView eyes=new FaceView(this,true);peeks.put(tab,eyes);if(shownLook!=null)eyes.show(shownLook,false);
            LinearLayout.LayoutParams band=new LinearLayout.LayoutParams(-1,-2);
            band.setMargins(-content.getPaddingLeft(),-content.getPaddingTop(),-content.getPaddingRight(),dp(12));content.addView(eyes,band);
            MainTab parent=tab.backTarget();
            if(parent!=MainTab.HOME){
                Button back=BrandUi.button(content,getString(titleOf(parent)),()->selectTab(parent),R.drawable.ic_pepouz_back,false);
                back.setCompoundDrawablesRelativeWithIntrinsicBounds(R.drawable.ic_pepouz_back,0,0,0);back.setCompoundDrawablePadding(dp(4));back.setTextSize(18);
                back.setContentDescription(getString(R.string.ui_back_to,getString(titleOf(parent))));
                LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-2,-2);lp.setMarginStart(-dp(8));back.setLayoutParams(lp);
            }
            BrandUi.title(content,tab==MainTab.ABOUT?R.string.about_title:titleOf(tab));
        }
        scroll.setVisibility(View.GONE);pages[tab.ordinal()]=scroll;
        host.addView(scroll,new FrameLayout.LayoutParams(-1,-1));
        return content;
    }
    /** Pages are built on first access, never during a normal launch. */
    private void ensurePage(MainTab tab){
        if(scroll(tab)!=null)return;
        LinearLayout content=page(tab);
        switch(tab){
            case ACTIVITY:buildActivity(content);break;
            case SETTINGS:buildSettings(content);break;
            case SITES:buildSites(content);break;
            case APPS:buildApps(content);break;
            case SECURITY:buildSecurity(content);break;
            case PERMISSIONS:buildPermissions(content);break;
            case HELP:buildHelp(content);break;
            case BATTERY:buildBattery(content);break;
            case SUPPORT:buildSupport(content);break;
            case ABOUT:buildAbout(content);break;
            case DATA:buildData(content);break;
            case LIMITS:buildLimits(content);break;
            case SOURCES:buildSources(content);break;
            case EXCEPTIONS:buildExceptions(content);break;
            case HOW:buildHow(content);break;
            case NOTICES:buildNotices(content);break;
            default:break;
        }
    }
    /** These pages show a fresh reading each time; an abandoned draft must not come back. */
    private static boolean fresh(MainTab tab){return tab==MainTab.SITES||tab==MainTab.APPS||tab==MainTab.SECURITY||tab==MainTab.PERMISSIONS||tab==MainTab.SOURCES||tab==MainTab.NOTICES||tab==MainTab.EXCEPTIONS||tab==MainTab.ABOUT;}
    private void drop(MainTab tab){
        host.removeView(scroll(tab));pages[tab.ordinal()]=null;peeks.remove(tab);
        if(tab==MainTab.SITES){siteDraft=null;siteInput=null;siteSearch=null;siteLegacy=null;siteRows=null;siteError=null;}
        if(tab==MainTab.APPS){appChoices=null;appChosen=null;appRows=null;appExclusionStatus=null;}
        if(tab==MainTab.SECURITY)securityRows=null;
        if(tab==MainTab.PERMISSIONS)permissionRows=null;
        if(tab==MainTab.NOTICES)noticeRows=null;
        if(tab==MainTab.EXCEPTIONS)allowedRows=excludedRows=null;
    }
    private boolean dirty(){return selectedTab==MainTab.SITES?sitesDirty():selectedTab==MainTab.APPS&&appsDirty();}
    private void selectTab(MainTab next){
        if(next==selectedTab)return;
        if(selectedTab!=null&&dirty()){
            ask(R.string.ui_domain_discard_title,getText(R.string.ui_domain_discard_detail),null,R.string.ui_domain_discard,()->openTab(next),R.string.ui_domain_keep_editing,null);return;
        }
        openTab(next);
    }
    private void openTab(MainTab next){
        MainTab previous=selectedTab;
        endTravel();
        ensurePage(next);
        // The face leaves Home for the band of the next page, or comes back: one face, never two.
        FaceTravel moving=null;
        if(resumed&&previous!=null&&(previous==MainTab.HOME||next==MainTab.HOME)&&UiMotion.allowed(host)){
            if(ground!=null&&ground.isRunning())ground.end();
            face.stop();
            moving=new FaceTravel(this,next==MainTab.HOME?face:peeks.get(next),false,()->shownGround);
            moving.leave(previous==MainTab.HOME?face:peeks.get(previous),host);
        }
        // Leaving a page invalidates its pending deliveries even if the user later returns.
        if(previous!=null){
            appsRequest++;installRequest++;diagnosticRequest++;invalidateSecurityDelivery();
            UiMotion.reset(scroll(previous));face.stop();
            scroll(previous).setVisibility(View.GONE);
            hideKeyboard();
            if(previous==MainTab.ACTIVITY)pickedDay=DayCounts.DAYS-1;
        }
        selectedTab=next;
        if(previous!=null&&previous!=next&&fresh(previous))drop(previous);
        refreshBottomNavigation();refreshFooter();show(homeBar,next==MainTab.HOME);
        if(started)render();
        scroll(next).setVisibility(View.VISIBLE);
        if(moving!=null)beginTravel(moving,next==MainTab.HOME,previous);else if(resumed)UiMotion.enterPage(scroll(next));
        if(resumed&&next==MainTab.ACTIVITY)week.enter();
        if(next==MainTab.APPS||next==MainTab.EXCEPTIONS)loadApps();
        if(next==MainTab.PERMISSIONS)visiblePermissions();
    }
    private void beginTravel(FaceTravel moving,boolean home,MainTab left){
        ScrollView page=scroll(MainTab.HOME);
        // Coming home, the page being left stays in place until the ground has covered it.
        final ScrollView covered=home&&pages[left.ordinal()]!=null?scroll(left):null;
        if(covered!=null)covered.setVisibility(View.VISIBLE);
        travel=moving;face.away(true);
        // Order while it moves: arriving page, coloured ground and face, then the words of Home.
        page.setVisibility(View.VISIBLE);page.setTranslationZ(2f);moving.setTranslationZ(1f);paintGround(shownGround);
        host.addView(moving,new FrameLayout.LayoutParams(-1,-1));
        final int white=getColor(R.color.pepouz_background);final android.animation.ArgbEvaluator mix=new android.animation.ArgbEvaluator();
        moving.start(UiMotion.TRAVEL_MS,t->{
            float words=UiMotion.clamp(home?(t-0.55f)/0.45f:1f-5f*t);
            presence(words);face.setAlpha(words);
            if(home){int bar=(Integer)mix.evaluate(UiMotion.clamp((t-0.5f)/0.25f),white,shownGround);homeBar.setBackgroundColor(bar);navigationBar.setBackgroundColor(bar);systemBars(shownGround,bar);}
            else{for(Button b:mainNav)b.setAlpha(1f);if(words==0f)page.setVisibility(View.GONE);}
        },null,()->{
            if(travel==moving)travel=null;
            if(covered!=null)covered.setVisibility(View.GONE);
            page.setTranslationZ(0f);face.away(false);face.setAlpha(1f);presence(1f);paintGround(shownGround);refreshBottomNavigation();
            page.setVisibility(selectedTab==MainTab.HOME?View.VISIBLE:View.GONE);
        });
    }
    private void hideKeyboard(){
        View focus=getCurrentFocus();if(focus==null)return;
        android.view.inputmethod.InputMethodManager keyboard=getSystemService(android.view.inputmethod.InputMethodManager.class);
        if(keyboard!=null)keyboard.hideSoftInputFromWindow(focus.getWindowToken(),0);
    }
    @Override public void onBackPressed(){
        MainTab target=selectedTab==null?null:selectedTab.backTarget();
        if(target!=null)selectTab(target);else super.onBackPressed();
    }
    private void buildBottomNavigation(LinearLayout root){
        LinearLayout bar=new LinearLayout(this);bar.setOrientation(LinearLayout.HORIZONTAL);navigationBar=bar;
        bar.setPadding(dp(16),0,dp(16),dp(4));
        MainTab[] tabs={MainTab.HOME,MainTab.ACTIVITY,MainTab.SETTINGS};
        for(int i=0;i<tabs.length;i++){
            MainTab target=tabs[i];
            Button action=pill(bar,titleOf(target),()->selectTab(target));
            action.setMinimumWidth(0);action.setMinWidth(0);action.setGravity(Gravity.CENTER);
            action.setTypeface(BrandUi.font(this,true));BrandUi.fit(action,15,(dp(getResources().getConfiguration().screenWidthDp)-dp(32))/3-dp(10));action.setPadding(dp(4),dp(8),dp(4),dp(6));action.setCompoundDrawablePadding(dp(3));
            action.setLayoutParams(new LinearLayout.LayoutParams(0,-2,1f));
            mainNav[i]=action;
        }
        root.addView(bar,new LinearLayout.LayoutParams(-1,-2));
    }
    private void refreshBottomNavigation(){
        MainTab main=selectedTab.primary();int selected=main==MainTab.HOME?0:main==MainTab.ACTIVITY?1:2;
        // Home is entirely in the colour of the state; other pages only borrow it for their band.
        boolean onFace=selectedTab==MainTab.HOME&&shownLook!=null;
        int ground=onFace?shownGround:getColor(R.color.pepouz_background),ink=getColor(onFace?shownLook.ink:R.color.pepouz_onsurface);
        navigationBar.setBackgroundColor(ground);
        if(shownLook!=null)systemBars(onFace?shownGround:getColor(shownLook.bg),ground);
        for(int i=0;i<mainNav.length;i++){
            Button b=mainNav[i];b.setSelected(i==selected);
            b.setTextColor(ink);b.setTypeface(BrandUi.font(this,i==selected));
            // The open page is told by its solid mark and bold word, and to a screen reader by its selected state.
            NavIcon icon=new NavIcon(this,i,i==selected,ink);
            b.setCompoundDrawableTintList(null);b.setCompoundDrawablesRelativeWithIntrinsicBounds(null,icon,null,null);
            android.graphics.drawable.GradientDrawable mask=BrandUi.shape(this,R.color.pepouz_onsurface,24);
            b.setBackground(new android.graphics.drawable.RippleDrawable(android.content.res.ColorStateList.valueOf(ink&0xffffff|0x26000000),null,mask));
        }
    }
    /** One main action kept in reach above the navigation, only where a page needs it. */
    private void refreshFooter(){
        int label=selectedTab==MainTab.BATTERY?R.string.battery_open:dirty()?R.string.ui_domain_apply:0;
        if(label==0){footer.removeAllViews();footer.setVisibility(View.GONE);return;}
        if(footer.getChildCount()!=0&&Integer.valueOf(label).equals(footer.getTag()))return;
        footer.removeAllViews();footer.setTag(label);
        LinearLayout holder=new LinearLayout(this);holder.setOrientation(LinearLayout.VERTICAL);
        primary(holder,label,()->{
            if(selectedTab==MainTab.BATTERY)openSetting(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,Uri.fromParts("package",getPackageName(),null)));
            else if(selectedTab==MainTab.SITES)saveSites();else if(selectedTab==MainTab.APPS)confirmApps();
        });
        footer.addView(holder);footer.setVisibility(View.VISIBLE);
    }
    private static boolean light(int color){return android.graphics.Color.luminance(color)>0.3f;}
    private void systemBars(int top,int bottom){
        // During the opening the bars follow the icon, not the page still hidden behind it.
        if(travel==null||!travel.opening)paintBars(top,bottom);
    }
    private void paintBars(int top,int bottom){
        Window window=getWindow();window.setStatusBarColor(top);window.setNavigationBarColor(bottom);
        View decor=window.getDecorView();int flags=decor.getSystemUiVisibility(),wanted=flags;
        wanted=light(top)?wanted|View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR:wanted&~View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
        wanted=light(bottom)?wanted|View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR:wanted&~View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
        if(wanted!=flags)decor.setSystemUiVisibility(wanted);
    }
    /** Colour and expression only. Words and actions are decided separately in render(). */
    private void applyLook(){
        boolean changed=shownLook!=null&&shownLook!=look;shownLook=look;
        if(changed&&travel!=null&&!travel.opening)endTravel();
        int target=getColor(look.bg),ink=getColor(look.ink);
        for(TextView v:new TextView[]{brand,status,statusDetail,homeAdvertisingCount,homeCountLabel,exceptionStatus})v.setTextColor(ink);
        face.show(look,resumed&&changed,look==VisageLook.PAUSED?pauseShare:1f);for(FaceView eyes:peeks.values())eyes.show(look,resumed&&changed);
        if(ground!=null)ground.cancel();
        if(!changed||!resumed||selectedTab!=MainTab.HOME||!UiMotion.allowed(face)){paintGround(target);refreshBottomNavigation();return;}
        // Finite: the page changes colour once, together with the expression. The new words appear on a ground
        // that already suits them: never dark on dark, never a hard cut.
        ground=android.animation.ValueAnimator.ofArgb(shownGround,target);ground.setDuration(UiMotion.GROUND_MS);
        ground.addListener(new android.animation.AnimatorListenerAdapter(){@Override public void onAnimationEnd(android.animation.Animator done){presence(1f);}});
        if(look==VisageLook.ACTIVE||look==VisageLook.PAUSED)UiMotion.felt(face);
        presence(0f);
        ground.addUpdateListener(a->{presence((a.getAnimatedFraction()-0.4f)/0.6f);paintGround((Integer)a.getAnimatedValue());if(selectedTab==MainTab.HOME){navigationBar.setBackgroundColor(shownGround);systemBars(shownGround,shownGround);}});
        refreshBottomNavigation();ground.start();
    }
    /** Opacity of everything written on the coloured page; the face keeps its own movement. */
    private void presence(float value){
        float alpha=Math.max(0f,Math.min(1f,value));
        for(View v:new View[]{brand,status,statusDetail,counterRow,exceptionStatus,toggle,mainNav[0],mainNav[1],mainNav[2]})v.setAlpha(alpha);
    }
    private void paintGround(int color){
        shownGround=color;
        // While the face travels, the ground belongs to it and the page above is transparent.
        int page=travel!=null&&!travel.opening?0:color;
        BrandUi.Page home=(BrandUi.Page)scroll(MainTab.HOME);
        // No edge fade over a transparent page: there is nothing of its own to fade into.
        home.ground=page;home.setVerticalFadingEdgeEnabled(page!=0);home.setBackgroundColor(page);homeBar.setBackgroundColor(color);
    }
    private void stopMotion(){
        endTravel();
        if(ground!=null){ground.cancel();ground=null;if(shownLook!=null){paintGround(getColor(shownLook.bg));refreshBottomNavigation();}}
        face.stop();for(FaceView eyes:peeks.values())eyes.stop();
        if(week!=null)week.stop();
    }

    // ---- Home
    private void buildHome(LinearLayout l){
        l.setClipChildren(false);l.setPadding(l.getPaddingLeft(),BrandUi.shortScreen(this)?dp(4):l.getPaddingTop(),l.getPaddingRight(),dp(BrandUi.shortScreen(this)?4:8));
        brand=words(getString(R.string.app_name),22);bold(brand);l.addView(brand);
        face=new FaceView(this,false);face.setOnTouchListener((v,e)->{if(e.getActionMasked()==MotionEvent.ACTION_DOWN)face.touched();return false;});
        LinearLayout.LayoutParams faceSize=new LinearLayout.LayoutParams(-1,-2);faceSize.setMargins(-l.getPaddingLeft(),0,-l.getPaddingRight(),dp(4));l.addView(face,faceSize);
        status=words("",44);status.setIncludeFontPadding(false);
        // Large, but never wider than its longest word on a narrow screen or with enlarged text.
        android.content.res.Configuration screen=getResources().getConfiguration();
        status.setTextSize(android.util.TypedValue.COMPLEX_UNIT_DIP,Math.max(24f,Math.min((BrandUi.shortScreen(this)?36f:46f)*screen.fontScale,(Math.min(screen.screenWidthDp,680)-48)/6.4f)));
        BrandUi.heading(status);status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);l.addView(status);
        statusDetail=words("",19);l.addView(statusDetail);
        // The figure and its word share one baseline.
        counterRow=new LinearLayout(this);counterRow.setBaselineAligned(true);
        homeAdvertisingCount=new AdaptiveCounterView(this,true);counterRow.addView(homeAdvertisingCount,new LinearLayout.LayoutParams(-2,-2));
        homeCountLabel=words("",17);homeCountLabel.setPadding(dp(10),0,0,0);
        counterRow.addView(homeCountLabel,new LinearLayout.LayoutParams(0,-2,1f));l.addView(counterRow);
        exceptionStatus=words(getText(R.string.ui_exceptions_unapplied),16);bold(exceptionStatus);
        exceptionStatus.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);exceptionStatus.setVisibility(View.GONE);l.addView(exceptionStatus);
        ((HomeColumn)l).fit(face,homeAdvertisingCount,brand,status,statusDetail,homeCountLabel,exceptionStatus);
        // A ready update stays discoverable without opening Settings.
        install=pill(homeBar,R.string.ui_install,this::installUpdate);install.setVisibility(View.GONE);
        toggle=primary(homeBar,R.string.enable_protection,this::primaryAction);
    }
    private boolean protectionActionAvailable(){return usable()&&selectedTab==MainTab.HOME;}
    private void primaryAction(){
        if(!protectionActionAvailable()||displayedAction==0)return;
        if(displayedAction==R.string.ui_install_open_settings){openSetting(new Intent(Settings.ACTION_WIRELESS_SETTINGS));return;}
        if(displayedAction==R.string.ui_verify_protection||displayedAction==R.string.retry&&DnsVpn.active){
            if(DnsVpn.active&&DnsVpn.tcpHealth.state()==TcpHealth.State.READY&&!DnsVpn.dnsOutage){
                // A healthy tunnel with incomplete filter coverage needs a filter check, not a reconstruction.
                toast(RefreshJob.retryFilters(this)?R.string.ui_filter_retry_scheduled:R.string.ui_filter_retry_failed);
                refreshSoon();return;
            }
            if(DnsVpn.active&&AutoStart.canResume(this)){
                try{startForegroundService(new Intent(this,DnsVpn.class).setAction(DnsVpn.RELOAD));}
                catch(RuntimeException failure){toast(R.string.ui_vpn_start_failed);}
                refreshSoon();return;
            }
            if(DnsVpn.recovering)return;
        }
        // Never reinterpret a stale retry/activate tap as a request to pause.
        if(displayedAction!=R.string.pause_protection&&(DnsVpn.active||DnsVpn.recovering)){refreshSoon();return;}
        if(displayedAction==R.string.pause_protection&&!DnsVpn.active&&!DnsVpn.recovering){refreshSoon();return;}
        toggleVpn();
    }
    private void toggleVpn(){
        if(!protectionActionAvailable())return;
        if(DnsVpn.active||DnsVpn.recovering)choosePause();
        else{
            Intent permission;
            // A few devices come without Android's VPN dialog, or refuse the question: say so instead of closing.
            try{permission=android.net.VpnService.prepare(this);}catch(RuntimeException unavailable){toast(R.string.ui_vpn_start_failed);return;}
            if(permission==null){startVpn();return;}
            ask(R.string.ui_protection_permission_title,getText(R.string.ui_protection_permission_detail),null,R.string.ui_protection_continue,()->{
                if(!protectionActionAvailable()||DnsVpn.active||DnsVpn.recovering)return;
                try{
                    Intent current=android.net.VpnService.prepare(this);
                    if(current!=null)startActivityForResult(current,10);else startVpn();
                }catch(RuntimeException unavailable){toast(R.string.ui_vpn_start_failed);}
            },R.string.later,null);
        }
        refreshSoon();
    }
    /** One gesture: the chosen duration is the confirmation. */
    private void choosePause(){
        if(DnsVpn.lockdownNow()){toast(R.string.ui_pause_lockdown);return;}
        LinearLayout choices=new LinearLayout(this);choices.setOrientation(LinearLayout.VERTICAL);
        int[] labels={R.string.pause_5,R.string.pause_15,R.string.pause_30,R.string.pause_60},minutes={5,15,30,60};
        for(int i=0;i<labels.length;i+=2){
            LinearLayout line=new LinearLayout(this);choices.addView(line,new LinearLayout.LayoutParams(-1,-2));
            for(int j=i;j<i+2;j++){
                final int value=minutes[j];
                Button b=pill(line,labels[j],()->pauseFor(value));
                BrandUi.fit(b,18,(BrandUi.sheetColumn(this)-dp(12))/2-dp(44));
                LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(0,-1,1f);lp.topMargin=dp(12);if(j>i)lp.setMarginStart(dp(12));b.setLayoutParams(lp);b.setMinHeight(dp(60));
            }
        }
        Button morning=pill(choices,PauseText.sameMorning(java.time.ZonedDateTime.now())?R.string.pause_this_morning:R.string.pause_morning,()->pauseFor(0));morning.setMinHeight(dp(60));((LinearLayout.LayoutParams)morning.getLayoutParams()).topMargin=dp(12);
        ask(R.string.ui_protection_pause_title,null,choices,0,null,R.string.cancel,null);
    }
    /** Zero means until 8 a.m. */
    private void pauseFor(int minutes){
        if(sheet!=null)sheet.dismiss();
        if(!protectionActionAvailable()||!(DnsVpn.active||DnsVpn.recovering))return;
        if(DnsVpn.lockdownNow()){toast(R.string.ui_pause_lockdown);return;}
        if(!(minutes==0?AutoStart.pauseUntilMorning(this):AutoStart.pause(this,minutes))){
            // AutoStart preserves confirmed activation on a failed pause.
            recordError("Choix de protection non enregistré");toast(R.string.ui_boot_choice_failed);
        }else if(!deliverChoice()){
            recordError("Reprise automatique indisponible");toast(R.string.ui_vpn_start_failed);
            // Cancel the pause request when delivery was not confirmed.
            AutoStart.finishPause(this);
        }
        refreshSoon();
    }

    private void recordError(String value){getSharedPreferences("bp",0).edit().putString("vpn_error",value).apply();}
    private boolean deliverChoice(){
        try{return startForegroundService(new Intent(this,DnsVpn.class).setAction(DnsVpn.USER_CHOICE))!=null;}
        catch(RuntimeException unavailable){return false;}
    }
    private void startVpn(){
        if(!AutoStart.remember(this,true)){recordError("Choix de protection non enregistré");toast(R.string.ui_boot_choice_failed);return;}
        if(!deliverChoice()){recordError("Démarrage automatique indisponible");toast(R.string.ui_vpn_start_failed);return;}
        startRequestedUntil=SystemClock.elapsedRealtime()+4000;
        Notifications.clearProtectionEvent(this);refreshSoon();maybeAskNotifications();
    }
    private void maybeAskNotifications(){
        SharedPreferences prefs=getSharedPreferences("bp",0);
        if(Build.VERSION.SDK_INT>=33&&checkSelfPermission("android.permission.POST_NOTIFICATIONS")!=PackageManager.PERMISSION_GRANTED&&!prefs.getBoolean("notifications_prompted",false)){
            prefs.edit().putBoolean("notifications_prompted",true).apply();
            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"},11);
        }
    }

    // ---- Activity
    private void buildActivity(LinearLayout activity){
        dayCount=new AdaptiveCounterView(this,false);activity.addView(dayCount,spaced(8));
        dayLabel=words("",20);dayLabel.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);activity.addView(dayLabel);
        week=new WeekView(this,day->{pickedDay=day;shownDay=Long.MIN_VALUE;render();});activity.addView(week,spaced(12));
        View rule=new View(this);rule.setBackgroundColor(getColor(R.color.visage_day));LinearLayout.LayoutParams thin=new LinearLayout.LayoutParams(-1,dp(2));thin.topMargin=dp(12);activity.addView(rule,thin);
        LinearLayout line=new LinearLayout(this);line.setGravity(Gravity.CENTER_VERTICAL);line.setMinimumHeight(dp(56));
        line.addView(words(getText(R.string.lifetime_label),19),new LinearLayout.LayoutParams(0,-2,1f));
        lifetimeCount=words("",20);bold(lifetimeCount);line.addView(lifetimeCount);activity.addView(line,new LinearLayout.LayoutParams(-1,-2));
        lifetimeAdvertisingWarning=warning(activity);
        note(activity,R.string.activity_note);
    }

    // ---- Settings
    private void buildSettings(LinearLayout page){
        group(page,R.string.ui_group_protection,8);
        settingsAds=protectionSwitch(page,R.string.experimental_advertising_heading,settingsAdsStatus=words("",16),on->requestLayer(SecurityChoiceCommand.Layer.ADVERTISING,on));
        settingsReinforced=protectionSwitch(page,R.string.reinforced_title,settingsReinforcedStatus=words("",16),this::chooseReinforced);
        settingsThreats=protectionSwitch(page,R.string.ui_security_status,settingsThreatsStatus=words("",16),on->requestLayer(SecurityChoiceCommand.Layer.SECURITY,on));
        exceptionsRow=row(page,R.string.ui_exceptions,()->selectTab(MainTab.EXCEPTIONS));exceptionsText="";
        group(page,R.string.ui_group_phone,20);
        row(page,R.string.ui_home_security,()->selectTab(MainTab.SECURITY));
        row(page,R.string.ui_settings_notifications_title,this::openNotificationSettings);
        settingsMotion=protectionSwitch(page,R.string.motion_title,settingsMotionStatus=words("",16),on->{UiMotion.want(this,on);if(!on)stopMotion();render();});
        group(page,R.string.app_name,20);
        updateRow=row(page,R.string.update_title,this::updateAction);updateText="";
        LinearLayout.LayoutParams wide=(LinearLayout.LayoutParams)updateRow.getLayoutParams();wide.setMargins(-dp(12),dp(4),-dp(12),dp(4));
        details=words("",16);details.setLineSpacing(0,1.15f);details.setTextColor(getColor(R.color.pepouz_onsurfacevariant));details.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);details.setVisibility(View.GONE);page.addView(details);
        row(page,R.string.how_title,()->selectTab(MainTab.HOW));
        row(page,R.string.support_title,()->selectTab(MainTab.HELP));
        row(page,R.string.tip_title,()->selectTab(MainTab.SUPPORT));
        row(page,R.string.ui_settings_about_title,()->selectTab(MainTab.ABOUT));
    }
    private void group(LinearLayout page,int title,int above){
        TextView v=words(getText(title),17);bold(v);v.setTextColor(getColor(R.color.visage_ok));v.setPadding(0,0,0,0);
        if(Build.VERSION.SDK_INT>=28)v.setAccessibilityHeading(true);page.addView(v,spaced(above));
    }
    private String exceptionsText,updateText,countedSites;
    private int siteCount;
    private void renderExceptionsRow(SharedPreferences prefs){
        String raw=prefs.getString("exceptions","");
        if(!raw.equals(countedSites)){countedSites=raw;siteCount=ExceptionInput.Draft.listEligible(raw)?new ExceptionInput.Draft(raw).entries.size():-1;}
        int apps=AppExclusions.current(this).size();
        String sites=siteCount<0?getString(R.string.ui_exceptions_many_sites):siteCount+(siteCount==1?" site":" sites"),text=siteCount==0&&apps==0?getString(R.string.ui_exceptions_none):
                siteCount==0?apps+(apps==1?" application":" applications"):apps==0?sites:sites+", "+apps+(apps==1?" application":" applications");
        if(!text.equals(exceptionsText)){exceptionsText=text;BrandUi.detail(exceptionsRow,getText(R.string.ui_exceptions),text);}
    }
    /** The switch shows the saved choice; the line under its name shows the observed state. */
    private Switch protectionSwitch(LinearLayout parent,int title,TextView state,java.util.function.Consumer<Boolean> request){
        LinearLayout row=new LinearLayout(this);row.setGravity(Gravity.CENTER_VERTICAL);row.setPadding(0,dp(8),0,dp(8));
        LinearLayout words=new LinearLayout(this);words.setOrientation(LinearLayout.VERTICAL);
        boolean main=title!=R.string.motion_title&&title!=R.string.reinforced_title;
        TextView name=words(getText(title),main?22:20);if(main)bold(name);BrandUi.fit(name,main?22:20,BrandUi.column(this)-dp(76));name.setPadding(0,0,0,0);words.addView(name);
        state.setPadding(0,0,dp(12),0);state.setTextColor(getColor(R.color.pepouz_onsurfacevariant));words.addView(state);
        row.addView(words,new LinearLayout.LayoutParams(0,-2,1f));
        Switch control=new Switch(this);control.setContentDescription(getString(title));control.setSaveEnabled(false);
        control.setMinimumHeight(dp(56));control.setMinimumWidth(dp(64));BrandUi.paint(control);
        control.setGravity(Gravity.CENTER_VERTICAL|Gravity.END);
        control.setOnClickListener(v->request.accept(control.isChecked()));
        row.addView(control,new LinearLayout.LayoutParams(-2,-2));parent.addView(row,new LinearLayout.LayoutParams(-1,-2));
        return control;
    }
    private void requestLayer(SecurityChoiceCommand.Layer layer,boolean enabled){
        if(!usable()||selectedTab!=MainTab.SETTINGS)return;
        Context app=getApplicationContext();
        if(layer==SecurityChoiceCommand.Layer.SECURITY)SECURITY_COMMAND.submit(layer,enabled,value->Rules.setSecurityRequested(app,value),task->new Thread(task,"bp-security-choice").start());
        else SECURITY_COMMAND.submit(layer,enabled,value->Rules.setAdvertisingRequested(app,value),task->new Thread(task,"bp-advertising-choice").start());
        refreshSoon();
    }
    /** Turning it on can take something away from a site: the consequence is said first. Turning it off is immediate. */
    private void chooseReinforced(boolean on){
        if(!usable()||selectedTab!=MainTab.SETTINGS)return;
        if(!on){requestReinforced(false);return;}
        settingsReinforced.setChecked(false);
        ask(R.string.reinforced_ask,getText(R.string.reinforced_detail),null,R.string.reinforced_enable,()->requestReinforced(true),R.string.cancel,null);
    }
    private void requestReinforced(boolean enabled){
        if(!usable()||selectedTab!=MainTab.SETTINGS)return;
        Context app=getApplicationContext();
        REINFORCED_COMMAND.submit(SecurityChoiceCommand.Layer.ADVERTISING,enabled,value->Rules.setReinforcedRequested(app,value),task->new Thread(task,"bp-reinforced-choice").start());
        refreshSoon();
    }
    /** Without the advertising filter this choice has no effect: it is shown off and kept for later. */
    private void renderReinforced(boolean advertising){
        SecurityChoiceCommand.Snapshot command=REINFORCED_COMMAND.snapshot();
        boolean idle=command.busy==null,on=advertising&&Rules.reinforcedRequested(this);
        settingsReinforced.setEnabled(idle&&advertising);
        if(idle&&settingsReinforced.isChecked()!=on)settingsReinforced.setChecked(on);
        setIfChanged(settingsReinforcedStatus,!idle?R.string.experimental_security_pending:command.advertisingFailed?R.string.experimental_security_failed:
                on?R.string.reinforced_on:R.string.reinforced_off);
    }
    private void renderSettingsChoices(Rules.ChoiceView view,int advertisingMessage,int securityMessage){
        SecurityChoiceCommand.Snapshot command=SECURITY_COMMAND.reconcile(SECURITY_COMMAND.snapshot(),view.available(),
                view.securityRequested,view.securityConfigured(),view.advertisingRequested,view.actual.advertisingEnabled,view.completedPublication);
        boolean idle=command.busy==null;
        settingsAds.setEnabled(idle);settingsThreats.setEnabled(idle);
        if(idle){
            if(settingsAds.isChecked()!=view.advertisingRequested)settingsAds.setChecked(view.advertisingRequested);
            if(settingsThreats.isChecked()!=view.securityRequested)settingsThreats.setChecked(view.securityRequested);
        }
        setIfChanged(settingsAdsStatus,command.busy==SecurityChoiceCommand.Layer.ADVERTISING?R.string.experimental_security_pending:
                command.advertisingFailure!=null||idle&&view.advertisingMismatch()?R.string.experimental_security_failed:advertisingMessage);
        setIfChanged(settingsThreatsStatus,command.busy==SecurityChoiceCommand.Layer.SECURITY?R.string.experimental_security_pending:
                command.securityFailure!=null||idle&&view.securityMismatch()?R.string.experimental_security_failed:securityMessage);
    }
    private void openNotificationSettings(){
        try{startActivity(new Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE,getPackageName()));}
        catch(ActivityNotFoundException|SecurityException e){toast(R.string.ui_settings_notifications_failed);}
    }

    // ---- Allowed sites: adding or removing one is saved at once
    private static final int SITES_SHOWN=200;
    private ExceptionInput.EditorState retainedSites;
    private ExceptionInput.Draft siteDraft;
    private String siteSaved;
    private Object siteRevision;
    private EditText siteInput,siteSearch,siteLegacy;
    private LinearLayout siteRows;
    private TextView siteError;
    private boolean sitesDirty(){
        if(siteLegacy!=null)return !siteSaved.equals(siteLegacy.getText().toString());
        return false;
    }
    /** Words typed but not added yet survive a rotation. */
    private boolean sitesTyping(){return sitesDirty()||siteDraft!=null&&(siteInput.getText().length()!=0||siteSearch!=null&&siteSearch.getText().length()!=0);}
    private ExceptionInput.EditorState sitesSnapshot(){
        return siteLegacy!=null?new ExceptionInput.EditorState(siteSaved,siteRevision,siteLegacy.getText().toString(),"","",true):
                new ExceptionInput.EditorState(siteSaved,siteRevision,siteDraft.raw(),siteInput.getText().toString(),siteSearch==null?"":siteSearch.getText().toString(),false);
    }
    private EditText field(LinearLayout parent,int label,LinearLayout.LayoutParams lp){
        EditText e=new EditText(this);e.setTextSize(19);e.setTypeface(BrandUi.font(this,false));e.setTextColor(getColor(R.color.pepouz_onsurface));
        e.setMinHeight(dp(60));e.setMinimumHeight(dp(60));e.setPadding(dp(22),dp(8),dp(22),dp(8));
        android.graphics.drawable.GradientDrawable box=BrandUi.shape(this,R.color.pepouz_surface,30);box.setStroke(dp(2),getColor(R.color.pepouz_onsurface));e.setBackground(box);
        e.setHint(label);e.setContentDescription(getString(label));PrivacyUi.privateInput(e);parent.addView(e,lp);return e;
    }
    private void buildSites(LinearLayout page){
        paragraph(page,R.string.ui_protection_domains_help);
        ExceptionInput.EditorState restore=retainedSites;retainedSites=null;
        siteSaved=getSharedPreferences("bp",0).getString("exceptions","");siteRevision=Rules.currentExceptionEdit();
        if(restore!=null&&!restore.matches(siteSaved,siteRevision)){toast(R.string.ui_domain_restore_conflict);restore=null;}
        // Historical oversized values must remain editable without allocating a large list.
        if(restore!=null?restore.legacy:!ExceptionInput.Draft.listEligible(siteSaved)){buildLongList(page,restore);return;}
        siteDraft=new ExceptionInput.Draft(restore==null?siteSaved:restore.raw);
        boolean stacked=BrandUi.narrow(this);
        LinearLayout entry=new LinearLayout(this);entry.setOrientation(stacked?LinearLayout.VERTICAL:LinearLayout.HORIZONTAL);entry.setGravity(Gravity.CENTER_VERTICAL);page.addView(entry,spaced(12));
        siteInput=field(entry,R.string.ui_domain_single_label,stacked?new LinearLayout.LayoutParams(-1,-2):new LinearLayout.LayoutParams(0,-2,1f));
        siteInput.setHint(R.string.ui_domain_single_hint);siteInput.setSingleLine(true);
        siteInput.setInputType(android.text.InputType.TYPE_CLASS_TEXT|android.text.InputType.TYPE_TEXT_VARIATION_URI|android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        siteInput.setImeOptions(siteInput.getImeOptions()|android.view.inputmethod.EditorInfo.IME_ACTION_DONE);
        siteInput.setOnEditorActionListener((v,action,event)->{addSite();return true;});
        siteInput.setFilters(new android.text.InputFilter[]{(source,start,end,dest,dstart,dend)->{
            if((long)dest.length()-(dend-dstart)+(end-start)<=254)return null;
            siteProblem(R.string.ui_domain_invalid);return dest.subSequence(dstart,dend);
        }});
        Button add=primary(entry,R.string.ui_domain_add,this::addSite);
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(stacked?-1:-2,-2);if(stacked)lp.topMargin=dp(8);else lp.setMarginStart(dp(8));add.setLayoutParams(lp);add.setMinHeight(dp(60));add.setMinimumHeight(dp(60));
        siteError=warning(page);
        if(siteDraft.entries.size()>8||restore!=null&&!restore.search.isEmpty()){
            siteSearch=field(page,R.string.ui_domain_search_label,spaced(12));siteSearch.setSingleLine(true);
            siteSearch.setFilters(new android.text.InputFilter[]{new android.text.InputFilter.LengthFilter(254)});
            if(restore!=null)siteSearch.setText(restore.search);
            onEdit(siteSearch,this::fillSites);
        }
        if(restore!=null)siteInput.setText(restore.input);
        onEdit(siteInput,()->{show(siteError,false);refreshFooter();});
        siteRows=new LinearLayout(this);siteRows.setOrientation(LinearLayout.VERTICAL);page.addView(siteRows,spaced(8));
        note(page,R.string.ui_domains_threats);
        fillSites();
    }
    private void onEdit(EditText field,Runnable action){
        field.addTextChangedListener(new android.text.TextWatcher(){
            public void beforeTextChanged(CharSequence s,int start,int count,int after){}
            // The keyboard may still deliver a word after the page is gone. Seen on Android 8.
            public void onTextChanged(CharSequence s,int start,int before,int count){if(siteError!=null)action.run();}
            public void afterTextChanged(android.text.Editable s){}
        });
    }
    private void siteProblem(int message){if(siteError==null)return;setIfChanged(siteError,message);show(siteError,true);}
    private void addSite(){
        if(!usable()||siteDraft==null)return;
        ExceptionInput.Draft.Add result=siteDraft.add(siteInput.getText().toString());
        if(result!=ExceptionInput.Draft.Add.OK){siteProblem(result==ExceptionInput.Draft.Add.DUPLICATE?R.string.ui_domain_duplicate:result==ExceptionInput.Draft.Add.TOO_LARGE?R.string.ui_domain_limit:R.string.ui_domain_invalid);siteInput.requestFocus();return;}
        siteInput.setText("");show(siteError,false);if(siteSearch!=null)siteSearch.setText("");
        fillSites();saveSites();
    }
    private void fillSites(){
        if(siteRows==null)return;
        siteRows.removeAllViews();
        List<Integer> matching=siteDraft.matchingIndices(siteSearch==null?"":siteSearch.getText().toString());
        if(matching.isEmpty()){siteRows.addView(words(getText(siteDraft.entries.isEmpty()?R.string.ui_domain_empty:R.string.ui_domain_search_empty),18));return;}
        for(int i=0;i<Math.min(SITES_SHOWN,matching.size());i++){
            final int draftIndex=matching.get(i);final String domain=siteDraft.entries.get(draftIndex);
            LinearLayout line=new LinearLayout(this);line.setGravity(Gravity.CENTER_VERTICAL);line.setMinimumHeight(dp(56));
            line.addView(words(domain,20),new LinearLayout.LayoutParams(0,-2,1f));
            line.addView(cross(domain,()->ask(R.string.ui_domain_remove_title,domain+"\n"+getString(R.string.ui_domain_remove_detail),null,R.string.ui_domain_remove,()->{
                if(siteDraft!=null&&draftIndex<siteDraft.entries.size()&&domain.equals(siteDraft.entries.get(draftIndex))){siteDraft.remove(draftIndex);fillSites();saveSites();}
            },R.string.cancel,null)));
            siteRows.addView(line,new LinearLayout.LayoutParams(-1,-2));
        }
        if(matching.size()>SITES_SHOWN)siteRows.addView(words(getText(R.string.ui_domain_more),16));
    }
    private void buildLongList(LinearLayout page,ExceptionInput.EditorState restore){
        paragraph(page,R.string.ui_domain_help);
        siteLegacy=field(page,R.string.ui_domain_single_label,spaced(12));siteLegacy.setHint(R.string.ui_domain_single_hint);
        siteLegacy.setInputType(android.text.InputType.TYPE_CLASS_TEXT|android.text.InputType.TYPE_TEXT_FLAG_MULTI_LINE|android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);siteLegacy.setMaxLines(10);
        siteError=warning(page);
        siteLegacy.setText(restore==null?siteSaved:restore.raw);
        // Reject an oversized edit instead of silently truncating a pasted domain.
        siteLegacy.setFilters(new android.text.InputFilter[]{(source,start,end,dest,dstart,dend)->{
            if(ExceptionInput.acceptsEdit(dest.length(),dend-dstart,end-start))return null;
            siteProblem(R.string.ui_domain_limit);return dest.subSequence(dstart,dend);
        }});
        onEdit(siteLegacy,()->{show(siteError,false);refreshFooter();});
        note(page,R.string.ui_domains_threats);
    }
    private void saveSites(){
        if(!usable()||selectedTab!=MainTab.SITES)return;
        String raw=siteLegacy!=null?siteLegacy.getText().toString():siteDraft.raw();
        ExceptionInput.Result validation=ExceptionInput.validate(raw);
        if(validation!=ExceptionInput.Result.OK){siteProblem(validation==ExceptionInput.Result.TOO_LARGE?R.string.ui_domain_limit:R.string.ui_domain_invalid);return;}
        if(!Rules.isCurrentExceptionEdit(siteRevision)){toast(R.string.ui_domain_restore_conflict);openTab(MainTab.EXCEPTIONS);return;}
        siteSaved=raw;siteRevision=storeSites(raw);hideKeyboard();refreshFooter();
    }
    private Object storeSites(String raw){
        Context app=getApplicationContext();final Object edit=Rules.saveExceptions(app,raw);refreshSoon();
        try{new Thread(()->{
            boolean success;try{Rules.load(app);success=true;}catch(Exception ignored){success=false;}
            final boolean applied=success;
            runOnUiThread(()->{if(usable()&&Rules.isCurrentExceptionEdit(edit))toast(applied&&!Rules.exceptionsPending()?R.string.ui_exceptions_saved:R.string.ui_exceptions_pending);});
        },"bp-exceptions").start();}catch(RuntimeException e){
            // The saved revision remains pending; never claim it was applied.
            toast(R.string.ui_exceptions_pending);
        }
        return edit;
    }

    // ---- Exceptions: what is let through, first; the two pages that change it, one touch away
    private static final int LISTED=5;
    private void buildExceptions(LinearLayout page){
        paragraph(page,R.string.ui_exceptions_help);
        group(page,R.string.ui_domains,16);
        allowedRows=new LinearLayout(this);allowedRows.setOrientation(LinearLayout.VERTICAL);page.addView(allowedRows,new LinearLayout.LayoutParams(-1,-2));
        group(page,R.string.ui_apps,20);
        appExclusionStatus=warning(page);
        excludedRows=new LinearLayout(this);excludedRows.setOrientation(LinearLayout.VERTICAL);page.addView(excludedRows,new LinearLayout.LayoutParams(-1,-2));
        excludedRows.addView(words(getText(R.string.ui_apps_loading),18));
        note(page,R.string.ui_exceptions_note);
        listAllowed();
    }
    /** One line with its cross. The question names what will change; nothing happens before the answer. */
    private void listed(LinearLayout rows,String name,int title,int detail,Runnable remove){
        LinearLayout line=new LinearLayout(this);line.setGravity(Gravity.CENTER_VERTICAL);line.setMinimumHeight(dp(56));
        line.addView(words(name,20),new LinearLayout.LayoutParams(0,-2,1f));
        line.addView(cross(name,()->ask(title,name+"\n"+getString(detail),null,R.string.ui_domain_remove,remove,R.string.cancel,null)));
        rows.addView(line,new LinearLayout.LayoutParams(-1,-2));
    }
    private ImageButton cross(String name,Runnable action){
        ImageButton remove=new ImageButton(this);remove.setImageResource(R.drawable.ic_pepouz_remove);remove.setContentDescription(getString(R.string.ui_domain_remove_named,name));
        android.util.TypedValue ripple=new android.util.TypedValue();
        if(getTheme().resolveAttribute(android.R.attr.selectableItemBackgroundBorderless,ripple,true))remove.setBackgroundResource(ripple.resourceId);
        remove.setOnClickListener(v->action.run());
        remove.setPadding(dp(32),dp(12),0,dp(12));remove.setLayoutParams(new LinearLayout.LayoutParams(dp(48),dp(48)));return remove;
    }
    private void listAllowed(){
        if(allowedRows==null)return;
        allowedRows.removeAllViews();
        final String raw=getSharedPreferences("bp",0).getString("exceptions","");final Object revision=Rules.currentExceptionEdit();
        boolean list=ExceptionInput.Draft.listEligible(raw);
        List<String> sites=list?new ExceptionInput.Draft(raw).entries:java.util.Collections.emptyList();
        for(int i=0;i<Math.min(LISTED,sites.size());i++){
            final int at=i;final String domain=sites.get(i);
            listed(allowedRows,domain,R.string.ui_domain_remove_title,R.string.ui_domain_remove_detail,()->{
                if(!usable()||selectedTab!=MainTab.EXCEPTIONS)return;
                ExceptionInput.Draft draft=new ExceptionInput.Draft(raw);
                if(!Rules.isCurrentExceptionEdit(revision)||at>=draft.entries.size()||!domain.equals(draft.entries.get(at))){toast(R.string.ui_domain_restore_conflict);listAllowed();return;}
                draft.remove(at);storeSites(draft.raw());listAllowed();
            });
        }
        row(allowedRows,!list||sites.size()>LISTED?R.string.ui_domains_all:R.string.ui_domains_open,()->selectTab(MainTab.SITES));
    }
    private void listExcluded(AppExclusionList choices){
        if(excludedRows==null)return;
        excludedRows.removeAllViews();
        int shown=0,total=choices==null?0:choices.selected.size();
        if(choices==null)excludedRows.addView(words(getText(R.string.ui_apps_failed),18));
        else for(int i=0;i<choices.packages.length&&shown<LISTED;i++){
            final String pkg=choices.packages[i];if(!choices.selected.contains(pkg))continue;
            shown++;
            listed(excludedRows,choices.name(i),R.string.ui_apps_remove_title,R.string.ui_apps_remove_detail,()->{
                java.util.Set<String> wanted=new java.util.HashSet<>(choices.selected);wanted.remove(pkg);saveApps(new java.util.HashSet<>(choices.selected),wanted);
            });
        }
        row(excludedRows,total>LISTED?R.string.ui_apps_all:R.string.ui_apps_open,()->selectTab(MainTab.APPS));
    }

    // ---- Excluded applications
    private static final java.util.concurrent.atomic.AtomicBoolean APP_EXCLUSION_BUSY=new java.util.concurrent.atomic.AtomicBoolean();
    private AppExclusionList appChoices;
    private java.util.Set<String> appChosen;
    private LinearLayout appRows;
    private boolean appsDirty(){return appChoices!=null&&!appChosen.equals(appChoices.selected);}
    private void buildApps(LinearLayout page){
        paragraph(page,R.string.ui_protection_apps_help);
        appExclusionStatus=warning(page);
        appRows=new LinearLayout(this);appRows.setOrientation(LinearLayout.VERTICAL);page.addView(appRows,spaced(8));
        appRows.addView(words(getText(R.string.ui_apps_loading),18));
    }
    private void appsFailed(){if(selectedTab==MainTab.EXCEPTIONS){listExcluded(null);return;}if(appRows==null)return;appRows.removeAllViews();appRows.addView(words(getText(R.string.ui_apps_failed),18));pill(appRows,R.string.retry,this::loadApps);}
    private void loadApps(){
        final long request=++appsRequest;
        Context app=getApplicationContext();
        try{new Thread(()->{
            AppExclusionList result=null;
            try{
                PackageManager pm=app.getPackageManager();
                java.util.Map<String,String> byPackage=new java.util.HashMap<>();
                Intent launcher=new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
                for(android.content.pm.ResolveInfo a:pm.queryIntentActivities(launcher,0)){
                    if(a.activityInfo==null)continue;
                    String pkg=a.activityInfo.packageName;
                    if(!pkg.equals(app.getPackageName())&&!byPackage.containsKey(pkg))byPackage.put(pkg,AppPermissionCheck.safeLabel(a.loadLabel(pm),pkg));
                }
                result=AppExclusionList.build(byPackage,AppExclusions.current(app),app.getPackageName(),app.getString(R.string.ui_apps_not_visible));
            }catch(RuntimeException ignored){}
            final AppExclusionList choices=result;
            runOnUiThread(()->{
                if(isFinishing()||isDestroyed()||request!=appsRequest||selectedTab!=MainTab.APPS&&selectedTab!=MainTab.EXCEPTIONS)return;
                if(choices==null)appsFailed();else if(selectedTab==MainTab.APPS)fillApps(choices);else listExcluded(choices);
            });
        },"bp-app-exceptions").start();}catch(RuntimeException e){appsFailed();}
    }
    private void fillApps(AppExclusionList choices){
        appChoices=choices;appChosen=new java.util.HashSet<>(choices.selected);appRows.removeAllViews();
        // Applications already let through come first; the order stays still while boxes are ticked.
        List<Integer> order=new java.util.ArrayList<>();
        for(int i=0;i<choices.packages.length;i++)if(choices.selected.contains(choices.packages[i]))order.add(i);
        for(int i=0;i<choices.packages.length;i++)if(!choices.selected.contains(choices.packages[i]))order.add(i);
        for(int i:order){
            final String pkg=choices.packages[i];
            CheckBox box=new CheckBox(this);box.setText(choices.name(i));box.setTextSize(20);box.setTypeface(BrandUi.font(this,false));box.setTextColor(getColor(R.color.pepouz_onsurface));
            box.setMinHeight(dp(56));box.setMinimumHeight(dp(56));box.setSaveEnabled(false);box.setChecked(appChosen.contains(pkg));
            // The box sits at the end of the line, under the thumb.
            box.setButtonDrawable(null);box.setCompoundDrawablesRelativeWithIntrinsicBounds(0,0,R.drawable.ic_pepouz_check,0);box.setCompoundDrawablePadding(dp(12));box.setPadding(0,dp(6),0,dp(6));
            box.setOnCheckedChangeListener((v,on)->{if(on)appChosen.add(pkg);else appChosen.remove(pkg);refreshFooter();});
            appRows.addView(box,new LinearLayout.LayoutParams(-1,-2));
        }
        refreshFooter();
    }
    private void confirmApps(){
        if(!usable()||selectedTab!=MainTab.APPS||!appsDirty()||APP_EXCLUSION_BUSY.get())return;
        java.util.Set<String> previous=new java.util.HashSet<>(appChoices.selected),wanted=new java.util.HashSet<>(appChosen),added=new java.util.HashSet<>(wanted);
        added.removeAll(previous);
        // Removing an exclusion restores the protection: only a new exclusion needs a confirmation.
        if(added.isEmpty()){saveApps(previous,wanted);return;}
        boolean one=added.size()==1;
        ask(one?R.string.ui_apps_confirm_one:R.string.ui_apps_confirm_many,getText(one?R.string.ui_apps_confirm_one_detail:R.string.ui_apps_confirm_many_detail),null,
                R.string.ui_apps_confirm_action,()->saveApps(previous,wanted),R.string.cancel,null);
    }
    private void saveApps(java.util.Set<String> expected,java.util.Set<String> chosen){
        if(!usable()||selectedTab!=MainTab.APPS&&selectedTab!=MainTab.EXCEPTIONS||!APP_EXCLUSION_BUSY.compareAndSet(false,true))return;
        Context app=getApplicationContext();
        try{new Thread(()->{
            boolean saved=false;
            try{saved=AppExclusions.save(app,expected,chosen);}catch(RuntimeException ignored){}
            final boolean persisted=saved;
            runOnUiThread(()->{
                APP_EXCLUSION_BUSY.set(false);
                boolean reloadFailed=false;
                if(persisted&&(DnsVpn.active||DnsVpn.recovering))try{
                    app.startForegroundService(new Intent(app,DnsVpn.class).setAction(DnsVpn.RELOAD));
                }catch(RuntimeException e){reloadFailed=true;}
                if(isFinishing()||isDestroyed())return;
                toast(!persisted?R.string.ui_apps_write_failed:reloadFailed?R.string.ui_apps_reload_failed:R.string.ui_exceptions_saved);
                if(selectedTab==MainTab.APPS||selectedTab==MainTab.EXCEPTIONS)loadApps();
                refreshSoon();
            });
        },"bp-app-exclusion-save").start();}catch(RuntimeException e){
            APP_EXCLUSION_BUSY.set(false);toast(R.string.ui_apps_write_failed);
        }
    }

    // ---- Phone security
    private void buildSecurity(LinearLayout page){
        securityRows=new LinearLayout(this);securityRows.setOrientation(LinearLayout.VERTICAL);page.addView(securityRows,new LinearLayout.LayoutParams(-1,-2));
        fillSecurity();
        row(page,R.string.ui_security_apps_title,()->selectTab(MainTab.PERMISSIONS));
        row(page,R.string.security_android,this::androidChecks);
        note(page,R.string.ui_protection_device_help);note(page,R.string.security_not_infected);
    }
    /** Read again on each return: the user may just have changed a setting. */
    private void fillSecurity(){
        List<Check> checks=deviceSecurity();int review=0;
        for(Check c:checks)if(c.finding.state==DeviceSecurityCheck.State.REVIEW)review++;
        securityRows.removeAllViews();
        securityRows.addView(words(review==0?getText(R.string.security_all_ok):getResources().getQuantityString(R.plurals.security_points,review,review),18));
        for(Check c:checks){
            boolean ok=c.finding.state==DeviceSecurityCheck.State.OBSERVED,unknown=c.finding.state==DeviceSecurityCheck.State.UNKNOWN;
            Button line=row(securityRows,c.title,()->openSetting(new Intent(c.setting)));
            BrandUi.state(line,getString(c.title),getString(ok?R.string.state_ok:unknown?R.string.state_unknown:R.string.state_review),
                    ok?R.color.visage_ok:unknown?R.color.pepouz_onsurfacevariant:R.color.visage_review,ok||unknown?null:c.finding.detail);
        }
    }
    private void androidChecks(){
        LinearLayout list=new LinearLayout(this);list.setOrientation(LinearLayout.VERTICAL);
        int[] labels={R.string.security_unknown_apps,R.string.security_overlay,R.string.security_defaults};
        String[] settings={Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,Settings.ACTION_MANAGE_OVERLAY_PERMISSION,Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS};
        for(int i=0;i<labels.length;i++){String setting=settings[i];row(list,labels[i],()->{if(sheet!=null)sheet.dismiss();openSetting(new Intent(setting));});}
        ask(R.string.security_android,null,list,0,null,R.string.support_close,null);
    }
    private void buildPermissions(LinearLayout page){
        paragraph(page,R.string.ui_security_apps_scope);
        permissionRows=new LinearLayout(this);permissionRows.setOrientation(LinearLayout.VERTICAL);page.addView(permissionRows,spaced(8));
        permissionRows.addView(words(getText(R.string.ui_apps_loading),18));
    }
    @Override protected void onAppPermissions(List<AppRow> rows,boolean partial){
        if(selectedTab!=MainTab.PERMISSIONS||permissionRows==null)return;
        permissionRows.removeAllViews();
        String summary=rows.isEmpty()?getString(partial?R.string.ui_security_apps_unavailable:R.string.ui_security_apps_empty):
                getResources().getQuantityString(R.plurals.ui_security_apps_count,rows.size(),rows.size())+". "+(partial?getString(R.string.ui_security_apps_partial)+" ":"")+getString(R.string.ui_security_apps_select);
        permissionRows.addView(words(summary,16));
        for(AppRow app:rows){
            Button line=BrandUi.button(permissionRows,app.label,()->openSetting(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,Uri.fromParts("package",app.pkg,null))),R.drawable.ic_pepouz_chevron,false);
            // Holding a permission is information, not a fault: no verdict is repeated on every line.
            if(app.group==1)BrandUi.state(line,app.label,getString(R.string.state_partial),R.color.pepouz_onsurfacevariant,app.detail);
            else BrandUi.detail(line,app.label,app.detail);
        }
    }

    // ---- Help and contact
    private void buildHelp(LinearLayout page){
        row(page,R.string.battery_title,()->selectTab(MainTab.BATTERY));
        row(page,R.string.support_bug,()->ask(R.string.report_title,getText(R.string.report_detail),null,R.string.report_yes,this::diagnostic,R.string.report_no,()->supportMail(true,"")));
        row(page,R.string.support_suggestion,()->supportMail(false,""));
        row(page,R.string.welcome_reopen,()->showWelcome(false));
        row(page,R.string.ui_android_vpn,()->openSetting(new Intent(Settings.ACTION_VPN_SETTINGS)));
        row(page,R.string.ui_stop_durable,this::stopDurably);
        if(BuildConfig.DEBUG)row(page,R.string.ui_test_center,this::openTests);
        note(page,R.string.support_privacy);
        TextView mail=words(SUPPORT_EMAIL,16);mail.setTextColor(getColor(R.color.pepouz_onsurfacevariant));mail.setTextIsSelectable(true);mail.setMinHeight(dp(48));mail.setGravity(Gravity.CENTER_VERTICAL);page.addView(mail);
    }
    private void openTests(){
        if(!BuildConfig.DEBUG)return;
        if(!usable()||selectedTab!=MainTab.HELP)return;
        startActivity(new Intent(this,TestCenterActivity.class));
    }
    private void stopDurably(){
        if(!usable()||selectedTab!=MainTab.HELP)return;
        if(DnsVpn.lockdownNow()){toast(R.string.ui_pause_lockdown);return;}
        ask(R.string.ui_stop_durable_title,getText(R.string.ui_stop_durable_detail),null,R.string.ui_stop_durable_action,()->{
            if(!usable()||selectedTab!=MainTab.HELP)return;
            if(DnsVpn.lockdownNow()){toast(R.string.ui_pause_lockdown);return;}
            boolean saved=AutoStart.remember(this,false);
            DnsVpn.stopNow(this);
            if(saved){getSharedPreferences("bp",0).edit().remove("vpn_error").apply();Notifications.protectionEvent(this,false,true);}
            else{recordError("Choix de protection non enregistré");toast(R.string.ui_boot_choice_failed);}
            openTab(MainTab.HOME);refreshSoon();
        },R.string.cancel,null);
    }
    private void buildBattery(LinearLayout page){
        paragraph(page,R.string.battery_intro);
        int[] steps={R.string.battery_step1,R.string.battery_step2};
        for(int i=0;i<steps.length;i++){
            LinearLayout line=new LinearLayout(this);page.addView(line,spaced(16));
            TextView number=BrandUi.text(this,Integer.toString(i+1),19,Gravity.CENTER);bold(number);number.setPadding(0,0,0,0);number.setBackground(BrandUi.shape(this,R.color.visage_active_bg,18));
            line.addView(number,new LinearLayout.LayoutParams(dp(36),dp(36)));
            TextView text=words(getText(steps[i]),19);text.setPadding(dp(16),dp(4),0,0);line.addView(text,new LinearLayout.LayoutParams(0,-2,1f));
        }
        ((LinearLayout.LayoutParams)note(page,R.string.battery_sleep).getLayoutParams()).topMargin=dp(20);
    }
    /** Numbers only: no visited site, no address, no network test. Added to a message the user reads first. */
    private void diagnostic(){
        if(!usable()||selectedTab!=MainTab.HELP||diagnosticBusy)return;
        final long request=++diagnosticRequest;diagnosticBusy=true;
        NetworkDiagnostics stats=DnsVpn.diagnostics;
        NetworkDiagnostics.Snapshot snap=stats.hasTunnel()?stats.snapshot():null;
        TcpHealth.State tcp=DnsVpn.tcpHealth.state();String route=DnsVpn.routeObservation();
        try{new Thread(()->{
            long measured;
            try{android.os.Debug.MemoryInfo memory=new android.os.Debug.MemoryInfo();android.os.Debug.getMemoryInfo(memory);measured=Long.parseLong(memory.getMemoryStat("summary.total-pss"));}
            catch(RuntimeException e){measured=-1;}
            final long pss=measured;
            runOnUiThread(()->{
                diagnosticBusy=false;
                if(usable()&&request==diagnosticRequest&&selectedTab==MainTab.HELP)supportMail(true,report(snap,pss,tcp,route));
            });
        },"bp-diagnostic").start();}catch(RuntimeException e){diagnosticBusy=false;toast(R.string.ui_diagnostic_failed);}
    }
    private String report(NetworkDiagnostics.Snapshot snap,long pss,TcpHealth.State tcp,String route){
        StringBuilder b=new StringBuilder("\n\n— Diagnostic —\n").append(status.getText()).append('\n');
        b.append(snap==null?getString(R.string.ui_diagnostic_no_data):getString(R.string.ui_diagnostic_summary,snap.completed(),snap.blocked(),snap.failed()));
        if(snap!=null){
            String[] names={"UDP IPv4","UDP IPv6","TCP IPv4","TCP IPv6"};
            for(int i=0;i<4;i++){
                long[] r=snap.rows[i];
                b.append('\n').append(names[i]).append(" : ").append(r[0]).append(" / ").append(r[1]).append(" / ").append(r[2]).append(" ; ms ")
                    .append(r[0]==0?"—":Long.toString(snap.mean(i))).append(" / ").append(r[0]==0?"—":Long.toString(r[4])).append(" ; ").append(r[5]).append(" / ").append(r[6]);
            }
            b.append("\nInvalides : ").append(snap.invalidPackets).append('\n').append(snap.details());
        }
        return b.append("\nTCP : ").append(tcp).append("\nRoute : ").append(route).append("\nPSS : ").append(pss<0?"indisponible":Long.toString(pss)).append(" Kio").toString();
    }
    private void supportMail(boolean bug,String attachment){
        if(!usable())return;
        String subject=getString(bug?R.string.support_bug_subject:R.string.support_suggestion_subject);
        String body=(bug?getString(R.string.support_bug_body,BuildConfig.VERSION_NAME,Build.VERSION.RELEASE,Build.MODEL)
                :getString(R.string.support_suggestion_body,BuildConfig.VERSION_NAME))+attachment;
        Uri uri=Uri.parse("mailto:"+SUPPORT_EMAIL+"?subject="+Uri.encode(subject)+"&body="+Uri.encode(body));
        try{startActivity(new Intent(Intent.ACTION_SENDTO,uri));}
        catch(ActivityNotFoundException|SecurityException failure){
            String draft=SUPPORT_EMAIL+"\n"+subject+"\n\n"+body;
            ask(bug?R.string.support_bug:R.string.support_suggestion,getString(R.string.support_no_mail),null,R.string.support_copy,()->{
                if(PrivacyUi.copySensitive(this,subject,draft))toast(R.string.support_copied);
            },R.string.support_close,null);
        }
    }

    // ---- Support Pépouz'
    private void buildSupport(LinearLayout page){
        paragraph(page,R.string.tip_free);paragraph(page,R.string.tip_detail);
        primary(page,R.string.tip_give,this::openSite);
        Button share=pill(page,R.string.tip_share,this::share);share.setMinHeight(dp(64));((LinearLayout.LayoutParams)share.getLayoutParams()).topMargin=dp(12);
        note(page,R.string.tip_note);
    }
    /** Opens the browser; no payment, account or identifier passes through the application. */
    private void openSite(){
        if(!usable())return;
        try{startActivity(new Intent(Intent.ACTION_VIEW,Uri.parse(SITE)).addCategory(Intent.CATEGORY_BROWSABLE));}
        catch(ActivityNotFoundException|SecurityException e){toast(R.string.tip_no_browser);}
    }
    private void share(){
        if(!usable())return;
        try{startActivity(Intent.createChooser(new Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT,getString(R.string.tip_message,SITE)),null));}
        catch(ActivityNotFoundException|SecurityException e){toast(R.string.tip_no_browser);}
    }

    // ---- How it works
    private void buildHow(LinearLayout page){
        bold(paragraph(page,R.string.how_intro));
        int[] icons={R.drawable.ic_how_ask,R.drawable.ic_how_check,R.drawable.ic_how_block,R.drawable.ic_how_help},
                titles={R.string.how_1,R.string.how_2,R.string.how_3,R.string.how_4},texts={R.string.how_1_text,R.string.how_2_text,R.string.how_3_text,R.string.how_4_text};
        for(int i=0;i<icons.length;i++){
            LinearLayout line=new LinearLayout(this);page.addView(line,spaced(16));
            ImageView icon=new ImageView(this);icon.setImageResource(icons[i]);icon.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);line.addView(icon,new LinearLayout.LayoutParams(dp(56),dp(56)));
            LinearLayout says=new LinearLayout(this);says.setOrientation(LinearLayout.VERTICAL);says.setPadding(dp(16),0,0,0);line.addView(says,new LinearLayout.LayoutParams(0,-2,1f));
            TextView title=words(getText(titles[i]),20);bold(title);title.setPadding(0,0,0,0);says.addView(title);
            TextView text=words(getText(texts[i]),18);text.setLineSpacing(0,1.1f);says.addView(text);
        }
        int[] questions={R.string.how_vpn,R.string.how_see,R.string.how_left},answers={R.string.how_vpn_text,R.string.how_see_text,R.string.how_left_text};
        for(int i=0;i<questions.length;i++){group(page,questions[i],20);((LinearLayout.LayoutParams)paragraph(page,answers[i]).getLayoutParams()).topMargin=0;}
        ((LinearLayout.LayoutParams)note(page,R.string.how_limit).getLayoutParams()).topMargin=dp(24);
    }

    // ---- About
    private void buildAbout(LinearLayout page){
        bold(paragraph(page,R.string.about_1));paragraph(page,R.string.about_2);paragraph(page,R.string.about_3);paragraph(page,R.string.about_4);
        bold(paragraph(page,R.string.about_5));paragraph(page,R.string.about_6);paragraph(page,R.string.about_7);paragraph(page,R.string.about_8);
        bold(paragraph(page,R.string.brand_slogan));
        row(page,R.string.ui_settings_privacy_title,()->selectTab(MainTab.DATA));
        row(page,R.string.limits_title,()->selectTab(MainTab.LIMITS));
        row(page,R.string.about_sources,()->selectTab(MainTab.SOURCES));
        TextView version=words(getString(R.string.brand_version,BuildConfig.VERSION_NAME),16);version.setTextColor(getColor(R.color.pepouz_onsurfacevariant));page.addView(version,spaced(12));
        // The number of the signed filters really in use: it grows by itself with every renewal.
        SecurityRulePublication.State filters=Rules.current();
        TextView lab=words(filters.advertisingProtection==SecurityRulePublication.AdvertisingProtection.ACTIVE&&filters.advertisingManifest!=null?
                getString(R.string.lab_version,filters.advertisingManifest.sequence()):getString(R.string.lab_unknown),16);
        lab.setTextColor(getColor(R.color.pepouz_onsurfacevariant));page.addView(lab);
        ((LinearLayout.LayoutParams)note(page,R.string.about_developer).getLayoutParams()).topMargin=0;
    }
    private void buildData(LinearLayout page){
        bold(paragraph(page,R.string.data_1));
        for(int line:new int[]{R.string.data_2,R.string.data_3,R.string.data_4,R.string.data_5})paragraph(page,line);
        bold(paragraph(page,R.string.data_6));
        paragraph(page,R.string.data_services);
    }
    private void buildLimits(LinearLayout page){
        for(int line:new int[]{R.string.limit_ads,R.string.limit_antivirus,R.string.limit_anonymous,R.string.limit_bypass,R.string.limit_vpn})paragraph(page,line);
        note(page,R.string.ui_activity_count_help);note(page,R.string.ui_lifetime_advertising_help);
    }
    /** One line for the application, then only what needs attention; every recorded problem stays visible. */
    private void renderUpdates(SharedPreferences prefs,Rules.ChoiceView choice,String error,boolean ready){
        long checked=prefs.getLong("apk_checked",0);java.time.ZoneId zone=java.time.ZoneId.systemDefault();
        String line=checkingInstall?getString(R.string.ui_install_checking):UpdateText.line(ready,prefs.getString("refresh_status",""),prefs.getString("apk_status",""),
                checked<=0?null:java.time.Instant.ofEpochMilli(checked).atZone(zone).toLocalDate(),java.time.LocalDate.now(zone));
        if(!line.equals(updateText)){updateText=line;BrandUi.notice(updateRow,getText(R.string.update_title),line,ready);}
        SecurityRulePublication.State actual=choice.actual;
        boolean legacy=actual.advertisingProtection==SecurityRulePublication.AdvertisingProtection.LEGACY;
        java.util.LinkedHashSet<String> lines=new java.util.LinkedHashSet<>();
        if(actual.loaded&&choice.advertisingRequested&&!legacy&&actual.advertisingProtection!=SecurityRulePublication.AdvertisingProtection.ACTIVE)
            lines.add(getString(R.string.filters_signed_state));
        // The sentence above already says that Pépouz’ is looking for them.
        if(lines.isEmpty()&&choice.advertisingRequested&&!legacy&&!Rules.maintenanceError(prefs,"signed_advertising_checked").isEmpty()
                ||choice.securityRequested&&Rules.hasConfiguredSecurityFeed()&&!Rules.maintenanceError(prefs,"signed_security_checked").isEmpty())lines.add(getString(R.string.retry_filters));
        // One announcement of a retry is enough.
        boolean announced=!lines.isEmpty();String refresh=prefs.getString("refresh_status","");
        // A retry is announced only when the line above does not already say that the search failed.
        boolean said=UpdateText.RETRY.equals(refresh)&&(announced||UpdateText.FAILED.equals(prefs.getString("apk_status","")));
        if(!said&&!UpdateText.SEARCHING.equals(refresh)&&!UpdateText.DONE.equals(refresh))lines.add(refresh);
        // Scheduling problems are independent of the last authenticated renewal.
        for(String key:new String[]{"filter_schedule_status","security_schedule_status","initial_filter_schedule_status","apk_schedule_status"})lines.add(prefs.getString(key,""));
        if(!error.isEmpty())lines.add(getString(R.string.vpn_error,error));
        lines.remove("");
        show(details,!lines.isEmpty());setIfChanged(details,android.text.TextUtils.join("\n",lines));
    }
    private void updateAction(){
        if(!usable()||selectedTab!=MainTab.SETTINGS)return;
        if(Updates.apk(this).exists())installUpdate();else{RefreshJob.manual(this);refreshSoon();}
    }

    // ---- Sources and licences
    /** Long legal text: small, selectable, never balanced line by line. */
    private void legal(LinearLayout page,CharSequence text){
        TextView v=words(text,16);v.setBreakStrategy(android.graphics.text.LineBreaker.BREAK_STRATEGY_SIMPLE);v.setLineSpacing(0,1.12f);v.setTextIsSelectable(true);page.addView(v,spaced(8));
    }
    private void buildSources(LinearLayout page){
        legal(page,getText(R.string.about_sources_intro));legal(page,getText(R.string.about_components));
        row(page,R.string.about_notices,()->selectTab(MainTab.NOTICES));
        legal(page,getText(R.string.about_rights_scope));legal(page,getText(R.string.about_dns_providers));legal(page,getText(R.string.about_source_code));
        try{
            String notice=read(getAssets().open("ADS-ATTRIBUTION.txt"),65536);
            legal(page,getText(R.string.about_adaway_source));legal(page,notice);
        }catch(java.io.FileNotFoundException absent){legal(page,getText(R.string.about_no_adaway_notice));
        }catch(java.io.IOException unavailable){legal(page,getText(R.string.about_notice_unavailable));}
        legal(page,getText(R.string.about_font));
        try{legal(page,read(getResources().openRawResource(R.raw.gabarito_ofl),65536));}
        catch(java.io.IOException unavailable){legal(page,getText(R.string.about_notice_unavailable));}
    }
    /** Closes the stream; refuses an empty or oversized notice instead of showing part of it. */
    private static String read(java.io.InputStream source,int limit) throws java.io.IOException {
        try(java.io.InputStream in=source){
            java.io.ByteArrayOutputStream bytes=new java.io.ByteArrayOutputStream();
            byte[] buffer=new byte[4096];int n;
            while((n=in.read(buffer))!=-1){
                if(bytes.size()+n>limit)throw new java.io.IOException("notice too large");
                bytes.write(buffer,0,n);
            }
            if(bytes.size()==0)throw new java.io.IOException("empty notice");
            return new String(bytes.toByteArray(),java.nio.charset.StandardCharsets.UTF_8);
        }
    }
    private void buildNotices(LinearLayout page){
        noticeRows=new LinearLayout(this);noticeRows.setOrientation(LinearLayout.VERTICAL);page.addView(noticeRows,new LinearLayout.LayoutParams(-1,-2));
        try{showNotice(read(getAssets().open("RUST-NOTICES.txt"),2097152),0);}
        catch(java.io.IOException unavailable){legal(noticeRows,getText(R.string.about_notice_unavailable));}
    }
    // One part at a time avoids laying out the entire inventory at once.
    private static final int NOTICE_PART=12000;
    private static int noticeEnd(String notices,int start){
        int end=Math.min(start+NOTICE_PART,notices.length());
        return end<notices.length()&&Character.isHighSurrogate(notices.charAt(end-1))?end-1:end;
    }
    private void showNotice(String notices,int start){
        if(noticeRows==null)return;
        noticeRows.removeAllViews();
        int next=noticeEnd(notices,start);
        legal(noticeRows,notices.substring(start,next));
        if(next<notices.length())pill(noticeRows,R.string.notice_next,()->turnNotice(notices,next));
        if(start>0)pill(noticeRows,R.string.notice_previous,()->{
            int previous=0;while(noticeEnd(notices,previous)<start)previous=noticeEnd(notices,previous);
            turnNotice(notices,previous);
        });
    }
    private void turnNotice(String notices,int start){
        if(!usable()||selectedTab!=MainTab.NOTICES)return;
        showNotice(notices,start);scroll(MainTab.NOTICES).scrollTo(0,0);
    }

    // ---- First opening
    private boolean welcomeSeen(){return getSharedPreferences("bp",0).getBoolean("welcome_v3_seen",false);}
    private void showWelcome(boolean first){
        if(isFinishing()||isDestroyed()||welcomeDialog!=null&&welcomeDialog.isShowing())return;
        if(first&&welcomeSeen())return;
        Dialog dialog=new Dialog(this,R.style.PepouzWelcome);
        ScrollView scroll=new BrandUi.Page(this,true);scroll.setFillViewport(true);scroll.setBackgroundColor(getColor(R.color.visage_active_bg));
        HomeColumn l=new HomeColumn(this);l.setOrientation(LinearLayout.VERTICAL);l.setPadding(dp(24),dp(24),dp(24),dp(20));l.setClipToPadding(false);l.setClipChildren(false);scroll.addView(l,new FrameLayout.LayoutParams(-1,-2));
        FaceView smile=new FaceView(this,false);smile.show(VisageLook.ACTIVE,false);
        LinearLayout.LayoutParams wide=new LinearLayout.LayoutParams(-1,-2);wide.setMargins(-dp(24),0,-dp(24),dp(8));l.addView(smile,wide);
        TextView title=words(getText(R.string.welcome_title),40);title.setIncludeFontPadding(false);BrandUi.heading(title);BrandUi.fit(title,40,dp(getResources().getConfiguration().screenWidthDp-48));l.addView(title);
        TextView message=paragraph(l,R.string.welcome_message),free=paragraph(l,R.string.welcome_free);
        l.addView(new Space(this),new LinearLayout.LayoutParams(1,0,1f));
        Button go=primary(l,first?R.string.welcome_activate:R.string.welcome_done,()->{
            dialog.dismiss();
            if(first){getSharedPreferences("bp",0).edit().putBoolean("welcome_v3_seen",true).putInt("news",NEWS).apply();
                if(usable()&&!DnsVpn.active&&!DnsVpn.recovering){selectTab(MainTab.HOME);toggleVpn();}
            }
        });
        BrandUi.paint(go,getColor(R.color.pepouz_primary),getColor(R.color.visage_active_bg));
        if(first){TextView vpn=BrandUi.text(this,getText(R.string.welcome_vpn),15,Gravity.CENTER);l.addView(vpn,spaced(8));l.fit(smile,null,title,message,free,go,vpn);}
        else l.fit(smile,null,title,message,free,go);
        dialog.setOnDismissListener(d->{if(welcomeDialog==dialog)welcomeDialog=null;});
        dialog.setContentView(scroll);
        Window window=dialog.getWindow();
        if(window!=null){
            window.setLayout(-1,-1);window.setStatusBarColor(getColor(R.color.visage_active_bg));window.setNavigationBarColor(getColor(R.color.visage_active_bg));
            window.getDecorView().setSystemUiVisibility(View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR|View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR);
        }
        welcomeDialog=dialog;dialog.show();
    }

    /** Once after an update, never on a first installation. Shown on Home, when nothing else is open. */
    private void showNews(){
        if(!usable()||welcomeDialog!=null||sheet!=null&&sheet.isShowing())return;
        newsDue=false;getSharedPreferences("bp",0).edit().putInt("news",NEWS).apply();
        LinearLayout lines=new LinearLayout(this);lines.setOrientation(LinearLayout.VERTICAL);
        for(int line:new int[]{R.string.news_1,R.string.news_2,R.string.news_3}){
            LinearLayout row=new LinearLayout(this);row.setPadding(0,dp(6),0,dp(6));
            TextView dot=words("•",19);dot.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);dot.setPadding(0,0,dp(12),0);row.addView(dot);
            TextView text=words(getText(line),19);text.setPadding(0,0,0,0);row.addView(text,new LinearLayout.LayoutParams(0,-2,1f));lines.addView(row);
        }
        ask(R.string.news_title,null,lines,R.string.welcome_done,null,0,null);
    }

    // ---- Observed state
    private void render(){
        boolean active=DnsVpn.active,recovering=DnsVpn.recovering,running=active||recovering;
        SharedPreferences prefs=getSharedPreferences("bp",0);
        String error=prefs.getString("vpn_error","");
        Rules.ChoiceView choiceView=Rules.choiceView(this);
        SecurityRulePublication.State actualSecurity=choiceView.actual;
        HomeUiState state=HomeUiState.resolve(active,recovering,DnsVpn.tcpHealth.state(),!error.isEmpty()||DnsVpn.privateDns,DnsVpn.dnsOutage);
        // Android accepted the start but the tunnel is not observed yet: say "starting", never "off", for at most 4 s.
        if(state!=HomeUiState.PAUSED)startRequestedUntil=0;
        else if(SystemClock.elapsedRealtime()<startRequestedUntil&&AutoStart.canResume(this)&&AutoStart.remaining(this)==0)state=HomeUiState.STARTING;
        // A ready tunnel alone is not enough for the positive overall indicator.
        boolean full=state.full();
        boolean settled=choiceView.stable&&!choiceView.securityMismatch()&&!choiceView.advertisingMismatch()
                &&!Rules.securityExceptionsPending()&&!Rules.securityExceptionsWriteFailed();
        boolean remoteSecurity=choiceView.securityRequested&&DnsVpn.protectiveRouteConfigured();
        boolean localSecurity=actualSecurity.protection==SecurityRulePublication.Protection.ACTIVE;
        boolean securityCovered=HomeUiState.securityCoverage(localSecurity,H4Admission.APPROVED_ROUTE,remoteSecurity);
        long pause=!running&&error.isEmpty()?AutoStart.remaining(this):0;
        pauseShare=pause>0?AutoStart.share(this):0f;
        boolean weakened=DnsVpn.threatsWeakened();
        HomeUiState.Coverage coverage=state.coverage(settled,actualSecurity.loaded,actualSecurity.advertisingActive(),securityCovered,weakened);
        look=VisageLook.of(state,coverage);boolean repaint=look!=shownLook;
        if(repaint)applyLook();else if(look==VisageLook.PAUSED)face.show(look,false,pauseShare);
        CharSequence title,description;
        if(pause>0){title=getText(R.string.ui_pause_active);description=PauseText.home(pause,java.time.ZonedDateTime.now());}
        else switch(state){
            case DNS_OUTAGE_UDP_ONLY:title=getText(R.string.dns_outage_udp_only);description=getText(R.string.dns_outage_udp_detail);break;
            case DNS_OUTAGE:title=getText(R.string.dns_outage);description=getText(R.string.dns_outage_detail);break;
            case DEGRADED:title=getText(R.string.ui_filters_partial);description=getText(R.string.tcp_degraded_detail);break;
            case INCIDENT:title=getText(R.string.error_title);description=getText(DnsVpn.privateDns?R.string.private_dns_detail:R.string.brand_error_detail);break;
            case STARTING:title=getText(R.string.tcp_starting);description=getText(R.string.ui_starting_detail);break;
            case RECONNECTING:title=getText(R.string.protection_reconnecting);description=getText(R.string.brand_reconnecting_detail);break;
            case ACTIVE:
                switch(coverage){
                    case BOTH:title=getText(R.string.ui_filters_active);description=getText(DnsVpn.excludedAppsApplied?R.string.brand_active_detail:R.string.ui_protection_normal);break;
                    case WEAKENED:title=getText(R.string.ui_filters_partial);description=getText(R.string.ui_weak_threats);break;
                    case PARTIAL:title=getText(R.string.ui_filters_partial);description=getText(actualSecurity.advertisingActive()?R.string.ui_partial_threats:R.string.ui_partial_ads);break;
                    case NONE:title=getText(R.string.error_title);description=getText(R.string.experimental_no_filter_detail);break;
                    default:title=getText(R.string.ui_filters_checking);description=getText(R.string.ui_filters_checking_detail);break;
                }
                break;
            case TRANSITION:title=getText(R.string.ui_filters_checking);description=getText(R.string.ui_filters_checking_detail);break;
            default:title=getText(R.string.protection_inactive);description=getText(R.string.brand_pause_detail);break;
        }
        setIfChanged(status,title);setIfChanged(statusDetail,description);
        show(exceptionStatus,Rules.exceptionsPending());
        // A layer the user switched off is a choice, not a failure: pausing stays the useful action.
        boolean chosen=coverage==HomeUiState.Coverage.PARTIAL&&(!choiceView.advertisingRequested||!choiceView.securityRequested);
        displayedAction=pause>0?R.string.ui_resume_now:
                DnsVpn.privateDns&&state==HomeUiState.INCIDENT?R.string.ui_install_open_settings:
                state==HomeUiState.STARTING||state==HomeUiState.RECONNECTING?0:
                state==HomeUiState.TRANSITION||full&&coverage==HomeUiState.Coverage.UNCONFIRMED?R.string.ui_verify_protection:
                state.warning()||coverage==HomeUiState.Coverage.PARTIAL&&!chosen||coverage==HomeUiState.Coverage.NONE?R.string.retry:
                active?R.string.pause_protection:R.string.enable_protection;
        // Nothing to press while Android starts or restores the tunnel; the place stays reserved.
        toggle.setVisibility(displayedAction==0?View.INVISIBLE:View.VISIBLE);
        if(displayedAction!=0)setIfChanged(toggle,displayedAction);
        if(repaint)BrandUi.paint(toggle,getColor(look.ink),getColor(look.bg));
        if(selectedTab!=MainTab.HOME)face.stop();
        AdvertisingCounter counter=((PepouzApp)getApplication()).advertisingCounter();
        long lifetimeAdvertising=counter.total();
        if(lifetimeAdvertising!=lastAdvertisingCount){homeAdvertisingCount.show(lifetimeAdvertising);homeCountLabel.setText(getText(single(lifetimeAdvertising)?R.string.home_count_one:R.string.home_count_many));lastAdvertisingCount=lifetimeAdvertising;}
        if(selectedTab==MainTab.ACTIVITY)renderActivity(counter,lifetimeAdvertising);
        if(selectedTab==MainTab.SETTINGS)renderSettingsChoices(choiceView,
                layer(choiceView.advertisingRequested,running,actualSecurity.loaded,actualSecurity.advertisingActive(),full&&choiceView.stable),
                threats(layer(choiceView.securityRequested,running,actualSecurity.loaded,securityCovered,full&&settled),weakened));
        if(selectedTab==MainTab.SETTINGS){
            renderReinforced(choiceView.advertisingRequested);
            boolean motion=UiMotion.wanted(this);if(settingsMotion.isChecked()!=motion)settingsMotion.setChecked(motion);
            setIfChanged(settingsMotionStatus,!motion?R.string.motion_off:UiMotion.systemAllows(this)?R.string.motion_on:R.string.motion_system);
        }
        if((selectedTab==MainTab.APPS||selectedTab==MainTab.EXCEPTIONS)&&appExclusionStatus!=null){
            boolean pending=DnsVpn.active&&!AppExclusions.current(this).equals(DnsVpn.appliedAppExclusions);
            if(pending)setIfChanged(appExclusionStatus,R.string.ui_apps_pending);
            show(appExclusionStatus,pending);
        }
        boolean ready=Updates.apk(this).exists();show(install,ready);
        if(selectedTab==MainTab.SETTINGS){renderExceptionsRow(prefs);renderUpdates(prefs,choiceView,error,ready);}
        updateInstallControls();
    }
    /** "Blocked" is written only for a layer observed on a settled, running tunnel. */
    private static int layer(boolean requested,boolean running,boolean loaded,boolean covered,boolean settled){
        return !requested?R.string.layer_off:!running?R.string.layer_paused:!loaded||!settled?R.string.layer_wait:covered?R.string.layer_on:R.string.layer_unavailable;
    }
    /** "Menaces" is feminine: the same states, in agreement. */
    private static int threats(int state,boolean weakened){return state==R.string.layer_on?weakened?R.string.layer_weak_threats:R.string.layer_on_threats:state==R.string.layer_off?R.string.layer_off_threats:state;}
    /** The interface is French on every phone: zero and one are singular, whatever the system language. */
    private static boolean single(long value){return value==0||value==1;}
    private void renderActivity(AdvertisingCounter counter,long lifetimeAdvertising){
        // One snapshot of seven numbers: the large figure is always the one of the chosen bar.
        java.util.Locale fr=java.util.Locale.FRENCH;long today=LocalAdvertisingCounter.today();long[] days=counter.week();
        long value=days[pickedDay];
        if(value!=shownDay||!dayCount.isLaidOut()){dayCount.show(value);shownDay=value;}
        String[] names=new String[days.length];CharSequence[] spoken=new CharSequence[days.length];CharSequence chosen="";
        for(int i=0;i<days.length;i++){
            boolean now=i==days.length-1;java.time.DayOfWeek day=java.time.LocalDate.ofEpochDay(today-(days.length-1-i)).getDayOfWeek();
            String full=now?getString(R.string.day_today):day.getDisplayName(java.time.format.TextStyle.FULL,fr),brief=day.getDisplayName(java.time.format.TextStyle.SHORT,fr).replace(".","");
            names[i]=now?getString(R.string.day_today_short):brief.substring(0,1).toUpperCase(fr)+brief.substring(1);
            spoken[i]=full+" : "+(days[i]<0?getString(R.string.day_unknown):CounterDisplay.exact(days[i],fr)+" "+getString(single(days[i])?R.string.home_count_one:R.string.home_count_many));
            if(i==pickedDay)chosen=days[i]<0?getString(R.string.day_unknown_detail):getString(single(days[i])?R.string.home_count_one:R.string.home_count_many)+" "+full;
        }
        setIfChanged(dayLabel,chosen);week.show(days,pickedDay,names,spoken);
        setIfChanged(lifetimeCount,lifetimeAdvertising<0?getString(R.string.ui_count_missing):CounterDisplay.exact(lifetimeAdvertising,fr));
        boolean healthy=counter.storageHealthy();
        if(!healthy)setIfChanged(lifetimeAdvertisingWarning,lifetimeAdvertising<0?R.string.ui_lifetime_advertising_unavailable:R.string.ui_lifetime_advertising_save_failed);
        show(lifetimeAdvertisingWarning,!healthy);
    }

    // ---- Application update
    private void updateInstallControls(){
        updateInstallControl(install);
    }
    private void updateInstallControl(Button b){
        if(b==null)return;
        if(b.isEnabled()==checkingInstall)b.setEnabled(!checkingInstall);
        setIfChanged(b,checkingInstall?R.string.ui_install_checking:R.string.ui_install);
    }
    private boolean installAllowed(){return usable()&&(selectedTab==MainTab.HOME||selectedTab==MainTab.SETTINGS);}
    private void installUpdate(){
        if(checkingInstall||!installAllowed())return;
        checkingInstall=true;updateInstallControls();
        final long request=++installRequest;
        Context app=getApplicationContext();
        try{new Thread(()->{
            Uri verified=null;boolean failed=false;
            // Fail closed; do not hand an unverified APK to Android.
            try{verified=Updates.verifiedUri(app);}catch(RuntimeException e){failed=true;}
            final Uri candidate=verified;final boolean ok=candidate!=null,checkFailed=failed;
            runOnUiThread(()->{
                checkingInstall=false;
                if(isFinishing()||isDestroyed())return;
                updateInstallControls();
                if(request!=installRequest||!installAllowed())return;
                if(checkFailed){toast(R.string.ui_update_check_failed);return;}
                if(!ok){toast(R.string.ui_update_invalid);return;}
                try{
                    if(!getPackageManager().canRequestPackageInstalls()){
                        ask(R.string.ui_install_permission_title,getText(R.string.ui_install_authorize),null,R.string.ui_install_open_settings,()->{
                            if(!installAllowed()||request!=installRequest)return;
                            try{startActivity(new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,Uri.parse("package:"+getPackageName())));}
                            catch(ActivityNotFoundException|SecurityException e){toast(R.string.ui_install_settings_failed);}
                        },R.string.later,null);
                        return;
                    }
                    ask(R.string.ui_install_confirm_title,getText(R.string.ui_install_confirm_detail),null,R.string.ui_install_confirm_action,()->{
                        if(!installAllowed()||request!=installRequest)return;
                        try{startActivity(new Intent(Intent.ACTION_VIEW).setDataAndType(candidate,"application/vnd.android.package-archive").addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION));}
                        catch(RuntimeException e){toast(R.string.ui_update_install_failed);}
                    },R.string.later,null);
                }catch(RuntimeException e){toast(R.string.ui_update_install_failed);}
            });
        },"bp-install-check").start();}catch(RuntimeException e){
            checkingInstall=false;updateInstallControls();
            toast(R.string.ui_update_check_failed);
        }
    }
}
