package fr.bloquepub.app;
import android.app.*;
import android.content.*;
import android.content.pm.PackageManager;
import android.net.*;
import android.os.*;
import android.provider.Settings;
import android.view.*;
import android.widget.*;
import android.graphics.Typeface;
import java.text.DateFormat;
import java.util.Date;

public final class MainActivity extends SecurityDiagnosticActivity {
    private TextView status,details,statusDetail,securityStatus,exceptionStatus;
    private AdaptiveCounterView homeAdvertisingCount,activityLifetime;
    private TextView protectionTitle,protectionDetail,protectionSecurity,protectionException,activityCount,activityScope,lifetimeAdvertisingWarning;
    private Button protectionToggle,settingsInstall,securityEnable,securityDisable;
    private final Button[] mainNav=new Button[3];
    private TextView activitySessionSummary;
    private long lastActivityLifetime=Long.MIN_VALUE,lastSessionTotal=Long.MIN_VALUE,lastSessionBlocked=Long.MIN_VALUE,lastSessionFailed=Long.MIN_VALUE;
    private int displayedAction=R.string.enable_protection;
    private TextView securityCommandStatus,advertisingStatus,homeAdvertisingStatus;
    private Button advertisingEnable,advertisingDisable;
    private static final SecurityChoiceCommand SECURITY_COMMAND=new SecurityChoiceCommand();
    private void requestSecurityChoice(boolean enabled){
        if(!resumed||selectedTab!=MainTab.PROTECTION&&selectedTab!=MainTab.SETTINGS||isFinishing()||isDestroyed())return;
        Context app=getApplicationContext();
        SECURITY_COMMAND.submit(SecurityChoiceCommand.Layer.SECURITY,enabled,value->Rules.setSecurityRequested(app,value),
                task->new Thread(task,"bp-security-choice").start());
        if(protectionCard!=null)renderSecurityChoice(Rules.choiceView(this));
        refreshSoon();
    }
    private void requestAdvertisingChoice(boolean enabled){
        if(!resumed||selectedTab!=MainTab.PROTECTION&&selectedTab!=MainTab.SETTINGS||isFinishing()||isDestroyed())return;
        Context app=getApplicationContext();
        SECURITY_COMMAND.submit(SecurityChoiceCommand.Layer.ADVERTISING,enabled,value->Rules.setAdvertisingRequested(app,value),
                task->new Thread(task,"bp-advertising-choice").start());
        if(protectionCard!=null)renderSecurityChoice(Rules.choiceView(this));
        refreshSoon();
    }
    private void renderSecurityChoice(Rules.ChoiceView view){
        boolean available=view.available();
        SecurityChoiceCommand.Snapshot command=SECURITY_COMMAND.reconcile(SECURITY_COMMAND.snapshot(),available,
                view.securityRequested,view.securityConfigured(),view.advertisingRequested,view.actual.advertisingEnabled,view.completedPublication);
        boolean enabled=command.busy==null;
        securityEnable.setEnabled(enabled);securityDisable.setEnabled(enabled);
        advertisingEnable.setEnabled(enabled);advertisingDisable.setEnabled(enabled);
        // Offer the one useful action. Keep both whenever the saved choice is not confirmed as applied.
        boolean securityUnclear=!view.actual.loaded||view.securityMismatch()||command.securityFailure!=null;
        boolean advertisingUnclear=!view.actual.loaded||view.advertisingRequested!=view.actual.advertisingEnabled||command.advertisingFailure!=null;
        show(securityEnable,securityUnclear||!view.securityRequested);show(securityDisable,securityUnclear||view.securityRequested);
        show(advertisingEnable,advertisingUnclear||!view.advertisingRequested);show(advertisingDisable,advertisingUnclear||view.advertisingRequested);
        StringBuilder message=new StringBuilder();
        if(command.busy!=null)message.append(getText(command.busy==SecurityChoiceCommand.Layer.SECURITY?
                R.string.experimental_security_pending_named:R.string.experimental_advertising_pending_named));
        appendChoiceFailure(message,command.securityFailure,R.string.experimental_security_failed_named,R.string.experimental_security_apply_failed_named);
        appendChoiceFailure(message,command.advertisingFailure,R.string.experimental_advertising_failed_named,R.string.experimental_advertising_apply_failed_named);
        if(available&&command.busy==null){
            if(view.advertisingMismatch())appendChoiceMessage(message,R.string.experimental_advertising_mismatch);
            if(view.securityMismatch())appendChoiceMessage(message,R.string.experimental_security_mismatch);
        }
        if(message.length()==0)message.append(getText(!view.actual.loaded?R.string.experimental_security_wait:R.string.experimental_security_choice_help));
        setIfChanged(securityCommandStatus,message.toString());
        if(!view.actual.loaded){
            // These are saved choices, not a claim that the VPN or either filter is active.
            setIfChanged(advertisingStatus,view.advertisingRequested?R.string.experimental_advertising_saved_on:R.string.experimental_advertising_saved_off);
            setIfChanged(protectionSecurity,view.securityRequested?R.string.experimental_security_saved_on:R.string.experimental_security_saved_off);
        }
    }
    private static void show(View view,boolean visible){
        int wanted=visible?View.VISIBLE:View.GONE;if(view.getVisibility()!=wanted)view.setVisibility(wanted);
    }
    private void appendChoiceFailure(StringBuilder message,SecurityChoiceCommand.Failure failure,int unconfirmed,int saved){
        if(failure!=null)appendChoiceMessage(message,failure.saved()?saved:unconfirmed);
    }
    private void appendChoiceMessage(StringBuilder message,int resource){
        if(message.length()!=0)message.append('\n');
        message.append(getText(resource));
    }
    private final ScrollView[] pages=new ScrollView[MainTab.values().length];
    private MainTab selectedTab;
    private boolean artworkStarted;
    private AlertDialog exceptionEditor,exceptionConfirmation,securityExceptionDialog;
    private TextView securityExceptionStatus,appExclusionStatus;
    private Button securityExceptionButton;
    private static final java.util.concurrent.atomic.AtomicBoolean SECURITY_EXCEPTION_BUSY=new java.util.concurrent.atomic.AtomicBoolean();
    private java.util.function.Supplier<ExceptionInput.EditorState> exceptionSnapshot;
    private ExceptionInput.EditorState retainedException;
    @Override public Object onRetainNonConfigurationInstance(){
        return isChangingConfigurations()&&exceptionEditor!=null&&exceptionEditor.isShowing()&&exceptionSnapshot!=null?new ExceptionInput.EditorTransfer(exceptionSnapshot.get()):null;
    }
    @Override protected void onDestroy(){
        if(welcomeDialog!=null)welcomeDialog.dismiss();
        if(securityExceptionDialog!=null)securityExceptionDialog.dismiss();
        if(exceptionConfirmation!=null)exceptionConfirmation.dismiss();
        exceptionConfirmation=null;
        if(exceptionEditor!=null)exceptionEditor.dismiss();
        exceptionEditor=null;exceptionSnapshot=null;retainedException=null;
        super.onDestroy();
    }
    private void trackExceptionEditor(AlertDialog dialog,java.util.function.Supplier<ExceptionInput.EditorState> snapshot){
        exceptionEditor=dialog;exceptionSnapshot=snapshot;
        dialog.setOnDismissListener(d->{if(exceptionEditor==dialog){exceptionEditor=null;exceptionSnapshot=null;}});
    }
    private void showExceptionConfirmation(AlertDialog.Builder builder){
        if(exceptionConfirmation!=null&&exceptionConfirmation.isShowing())return;
        AlertDialog confirmation=builder.create();exceptionConfirmation=confirmation;
        confirmation.setOnDismissListener(d->{if(exceptionConfirmation==confirmation)exceptionConfirmation=null;});
        confirmation.show();
    }
    private BrandUi.Card hero,protectionCard;private BrandUi.Section settings,vpnDetails,advancedSettings;private int heroBackground=-1,heroText=-1;private long lastBlocked=Long.MIN_VALUE,lastAdvertisingCount=Long.MIN_VALUE;private String lastRefreshStatus,lastFilterStatus,lastApkStatus,lastError;private ImageView protectionMascot;private FaceView face;private TextView brand,homeCountLabel;private final java.util.List<FaceView> peeks=new java.util.ArrayList<>();private VisageLook look,shownLook;private LinearLayout navigationBar;private Switch settingsAds,settingsThreats;private TextView settingsAdsStatus,settingsThreatsStatus;private SessionBarView sessionBar;private ImageButton homePause,homeRefresh;private TextView homeRefreshStatus;private Button toggle,install,diagnosticButton,appsButton;private final Handler h=new Handler(Looper.getMainLooper());private boolean resumed, checkingInstall;private long fastUntil,appsRequest,installRequest,diagnosticRequest;private String filterLabel;private long lastAdsCheck=Long.MIN_VALUE;
    private final Runnable tick=new Runnable(){public void run(){if(!resumed)return;render();h.postDelayed(this,UiRefresh.interval(DnsVpn.active,DnsVpn.recovering||DnsVpn.tcpHealth.state()==TcpHealth.State.STARTING||SystemClock.elapsedRealtime()<fastUntil));}};
    private void refreshSoon(){fastUntil=SystemClock.elapsedRealtime()+5000;if(resumed){h.removeCallbacks(tick);h.post(tick);}}
    private static void setIfChanged(TextView v,CharSequence value){if(!android.text.TextUtils.equals(v.getText(),value))v.setText(value);}
    private void setIfChanged(TextView v,int resource){setIfChanged(v,getText(resource));}
    private int dp(int x){return BrandUi.dp(this,x);}
    private TextView text(String s,int size){return BrandUi.text(this,s,size,Gravity.CENTER);}
    private void bold(TextView v){v.setTypeface(BrandUi.font(this,true));}
    private void stateHeading(TextView v){bold(v);if(Build.VERSION.SDK_INT>=28)v.setAccessibilityHeading(true);}
    private Button button(LinearLayout l,String s,Runnable r){return button(l,s,r,0,false);}
    private Button button(LinearLayout l,String s,Runnable r,int icon,boolean primary){
        return BrandUi.button(l,s,r,icon,primary);
    }
    @Override public void onCreate(Bundle b){
        // The system owns the starting window. Restore the normal theme before inflating UI.
        setTheme(R.style.AppTheme);super.onCreate(b);if(Build.VERSION.SDK_INT>=33)setRecentsScreenshotEnabled(false);Notifications.channels(this);RefreshJob.schedule(this);Updates.cleanupAsync(this);
        LinearLayout root=new LinearLayout(this);root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(getColor(R.color.pepouze_background));
        FrameLayout host=new FrameLayout(this);root.addView(host,new LinearLayout.LayoutParams(-1,0,1f));
        LinearLayout l=page(host,MainTab.HOME,R.id.ui_scroll);
        page(host,MainTab.PROTECTION,R.id.ui_scroll_protection);
        page(host,MainTab.ACTIVITY,R.id.ui_scroll_activity);
        page(host,MainTab.SETTINGS,R.id.ui_scroll_settings);
        setContentView(root);
        buildBottomNavigation(root);
        brand=text(getString(R.string.app_name).replace('\'','’'),22);brand.setGravity(Gravity.START);bold(brand);
        LinearLayout header=new LinearLayout(this);header.setGravity(Gravity.CENTER_VERTICAL);
        l.addView(header,new LinearLayout.LayoutParams(-1,-2));
        header.addView(brand,new LinearLayout.LayoutParams(0,-2,1f));
        homePause=homeAction(header,R.drawable.ic_pepouze_pause,R.string.pause_protection,this::toggleVpn);
        homeRefresh=homeAction(header,R.drawable.ic_pepouze_refresh,R.string.ui_refresh,()->{
            if(!resumed||selectedTab!=MainTab.HOME||isFinishing()||isDestroyed())return;
            RefreshJob.manual(this);refreshSoon();
        });
        homeRefreshStatus=text("",14);homeRefreshStatus.setGravity(Gravity.START);homeRefreshStatus.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        homeRefreshStatus.setVisibility(View.GONE);l.addView(homeRefreshStatus);
        hero=BrandUi.card(l,R.color.pepouze_surface);
        // The page itself is the face: the state fills the screen, down to the main action.
        hero.setPadding(0,0,0,0);hero.setClipChildren(false);l.setClipChildren(false);
        LinearLayout.LayoutParams heroSize=(LinearLayout.LayoutParams)hero.getLayoutParams();heroSize.height=0;heroSize.weight=1f;
        face=new FaceView(this,false);
        LinearLayout.LayoutParams faceSize=new LinearLayout.LayoutParams(-1,-2);faceSize.setMargins(-l.getPaddingLeft(),0,-l.getPaddingRight(),dp(4));hero.addView(face,faceSize);
        status=text("",44);status.setIncludeFontPadding(false);
        // Large, but never wider than its longest word on a narrow screen or with enlarged text.
        android.content.res.Configuration screen=getResources().getConfiguration();
        status.setTextSize(android.util.TypedValue.COMPLEX_UNIT_DIP,Math.max(24f,Math.min(46f*screen.fontScale,(Math.min(screen.screenWidthDp,680)-48)/6.4f)));
        stateHeading(status);status.setGravity(Gravity.START);status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);status.setTextColor(getColor(R.color.pepouze_onsurface));hero.addView(status);
        statusDetail=text("",18);statusDetail.setGravity(Gravity.START);statusDetail.setTextColor(getColor(R.color.pepouze_onsurface));hero.addView(statusDetail);
        // A single status card on Home. Detailed controls and diagnostics stay in their tabs.
        securityStatus=text("",18);securityStatus.setTextColor(getColor(R.color.pepouze_onsurface));
        securityStatus.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);hero.addView(securityStatus);
        homeAdvertisingStatus=text("",18);homeAdvertisingStatus.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);hero.addView(homeAdvertisingStatus);

        LinearLayout counterRow=new LinearLayout(this);counterRow.setGravity(Gravity.CENTER_VERTICAL);counterRow.setPadding(0,dp(12),0,0);
        homeAdvertisingCount=new AdaptiveCounterView(this,true);counterRow.addView(homeAdvertisingCount,new LinearLayout.LayoutParams(-2,-2));
        homeCountLabel=text(getString(R.string.ui_home_count_label),16);homeCountLabel.setGravity(Gravity.START);homeCountLabel.setPadding(dp(10),0,0,0);
        counterRow.addView(homeCountLabel,new LinearLayout.LayoutParams(0,-2,1f));hero.addView(counterRow);
        hero.addView(new Space(this),new LinearLayout.LayoutParams(1,0,1f));
        toggle=button(hero,getString(R.string.enable_protection),this::primaryAction,0,true);
        exceptionStatus=text(getString(R.string.ui_exceptions_unapplied),16);bold(exceptionStatus);
        exceptionStatus.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);exceptionStatus.setGravity(Gravity.START);exceptionStatus.setVisibility(View.GONE);l.addView(exceptionStatus);
        // A pending update must stay discoverable without opening the optional settings.
        install=button(l,getString(R.string.ui_install),this::installUpdate,0,false);
        install.setVisibility(View.GONE);
        // Restore previously visited pages before Android restores their view hierarchy.
        if(b!=null){
            if(b.getBoolean("built_protection"))ensurePage(MainTab.PROTECTION,b);
            if(b.getBoolean("built_activity"))ensurePage(MainTab.ACTIVITY,b);
            if(b.getBoolean("built_settings"))ensurePage(MainTab.SETTINGS,b);
            ensurePage(MainTab.restore(b.getString("main_tab")),b);
        }
        selectTab(MainTab.restore(b==null?null:b.getString("main_tab")));
        Object retained=getLastNonConfigurationInstance();
        if(retained instanceof ExceptionInput.EditorTransfer)retainedException=((ExceptionInput.EditorTransfer)retained).take();
    }
    // Build secondary view trees only on first access, not during a normal Home launch.
    // Once built they remain owned by this Activity; no application/static view references.
    private ImageButton homeAction(LinearLayout parent,int drawable,int label,Runnable action){
        ImageButton button=new ImageButton(this);
        button.setImageResource(drawable);button.setColorFilter(getColor(R.color.pepouze_onsurface));
        button.setContentDescription(getString(label));
        android.util.TypedValue background=new android.util.TypedValue();
        if(getTheme().resolveAttribute(android.R.attr.selectableItemBackgroundBorderless,background,true))button.setBackgroundResource(background.resourceId);
        button.setOnClickListener(v->action.run());
        parent.addView(button,new LinearLayout.LayoutParams(dp(48),dp(48)));
        return button;
    }
    private void ensurePage(MainTab tab,Bundle b){
        LinearLayout content=(LinearLayout)pages[tab.ordinal()].getChildAt(0);
        switch(tab){
            case PROTECTION: if(protectionCard==null)buildProtection(content,b);break;
            case ACTIVITY: if(activityCount==null)buildActivity(content);break;
            case SETTINGS: if(settings==null)buildSettings(content,b);break;
            default: break;
        }
    }
    private void buildProtection(LinearLayout protection,Bundle b){
        addPageNavigation(protection,R.string.ui_back,0,MainTab.SETTINGS,Gravity.START);
        BrandUi.heading(protection,R.string.ui_tab_protection);
        protectionCard=BrandUi.card(protection,R.color.pepouze_surface);
        protectionMascot=new ImageView(this);protectionMascot.setScaleType(ImageView.ScaleType.FIT_CENTER);protectionMascot.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        LinearLayout.LayoutParams protectionMp=new LinearLayout.LayoutParams(dp(64),dp(64));protectionMp.gravity=Gravity.CENTER_HORIZONTAL;protectionCard.addView(protectionMascot,protectionMp);
        protectionTitle=text("",20);stateHeading(protectionTitle);protectionTitle.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);protectionCard.addView(protectionTitle);
        protectionDetail=text("",16);protectionCard.addView(protectionDetail);
        protectionToggle=button(protectionCard,getString(R.string.enable_protection),this::primaryAction,0,true);
        protectionException=text(getString(R.string.ui_exceptions_unapplied),14);protectionException.setTextColor(getColor(R.color.pepouze_error));
        protectionException.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);protectionException.setGravity(Gravity.START);protectionException.setVisibility(View.GONE);protection.addView(protectionException);
        securityCommandStatus=text("",14);securityCommandStatus.setGravity(Gravity.START);
        securityCommandStatus.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);protection.addView(securityCommandStatus);
        BrandUi.heading(protection,R.string.experimental_advertising_heading);
        LinearLayout adCard=BrandUi.card(protection,R.color.pepouze_surface);
        advertisingStatus=text("",16);advertisingStatus.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);adCard.addView(advertisingStatus);
        protectionHelp(adCard,R.string.experimental_advertising_help);
        advertisingEnable=button(adCard,getString(R.string.experimental_advertising_enable),()->requestAdvertisingChoice(true));
        advertisingDisable=button(adCard,getString(R.string.experimental_advertising_disable),()->requestAdvertisingChoice(false));
        BrandUi.heading(protection,R.string.ui_security_status);
        LinearLayout cyberCard=BrandUi.card(protection,R.color.pepouze_surface);
        protectionSecurity=text("",16);protectionSecurity.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);protectionSecurity.setGravity(Gravity.START);cyberCard.addView(protectionSecurity);
        protectionHelp(cyberCard,R.string.ui_protection_cyber_help);

        securityEnable=button(cyberCard,getString(R.string.experimental_security_enable),()->requestSecurityChoice(true));
        securityDisable=button(cyberCard,getString(R.string.experimental_security_disable),()->requestSecurityChoice(false));
        BrandUi.heading(protection,R.string.ui_home_security);
        LinearLayout deviceCard=BrandUi.card(protection,R.color.pepouze_surface);
        protectionHelp(deviceCard,R.string.ui_protection_device_help);
        button(deviceCard,getString(R.string.ui_device_security),this::deviceSecurity,R.drawable.ic_pepouze_shield,false);
        BrandUi.heading(protection,R.string.ui_filter_settings);
        LinearLayout exclusionsCard=BrandUi.card(protection,R.color.pepouze_surface);
        securityExceptionButton=button(exclusionsCard,getString(R.string.ui_security_exceptions),this::openSecurityExceptions,R.drawable.ic_pepouze_shield,false);
        securityExceptionStatus=text("",14);securityExceptionStatus.setGravity(Gravity.START);
        securityExceptionStatus.setTextColor(getColor(R.color.pepouze_error));
        securityExceptionStatus.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        securityExceptionStatus.setVisibility(View.GONE);exclusionsCard.addView(securityExceptionStatus);
        protectionHelp(exclusionsCard,R.string.ui_protection_apps_help);
        appsButton=button(exclusionsCard,getString(R.string.ui_apps),this::appExceptions,R.drawable.ic_pepouze_apps,false);
        appExclusionStatus=text("",14);appExclusionStatus.setGravity(Gravity.START);
        appExclusionStatus.setTextColor(getColor(R.color.pepouze_error));
        appExclusionStatus.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        appExclusionStatus.setVisibility(View.GONE);exclusionsCard.addView(appExclusionStatus);
        vpnDetails=new BrandUi.Section(protection,R.string.ui_android_vpn,R.drawable.ic_pepouze_settings);
        protectionHelp(vpnDetails.body,R.string.brand_limits);
        button(vpnDetails.body,getString(R.string.ui_android_vpn),this::openVpnSettings,R.drawable.ic_pepouze_settings,false);

        if(b!=null)vpnDetails.setExpanded(b.getBoolean("vpn_details_open"));
        // Force initial colours for the newly built card.
        heroBackground=-1;heroText=-1;
    }
    private void buildActivity(LinearLayout activity){
        BrandUi.heading(activity,R.string.ui_tab_activity);
        LinearLayout lifetimeCard=BrandUi.card(activity,R.color.pepouze_surface);
        TextView lifetimeTitle=text(getString(R.string.ui_lifetime_title)+" "+getString(R.string.ui_lifetime_scope).toLowerCase(java.util.Locale.FRENCH),20);lifetimeTitle.setGravity(Gravity.START);lifetimeCard.addView(lifetimeTitle);
        activityLifetime=new AdaptiveCounterView(this,false);lifetimeCard.addView(activityLifetime);
        LinearLayout activityStats=BrandUi.card(activity,R.color.pepouze_surface);
        activityScope=text("",26);bold(activityScope);activityScope.setGravity(Gravity.START);activityStats.addView(activityScope);
        sessionBar=new SessionBarView(this);LinearLayout.LayoutParams sessionSize=new LinearLayout.LayoutParams(-1,-2);
        sessionSize.topMargin=dp(8);sessionSize.bottomMargin=dp(12);activityStats.addView(sessionBar,sessionSize);
        LinearLayout blockedRow=new LinearLayout(this);blockedRow.setGravity(Gravity.CENTER_VERTICAL);
        TextView blockedLabel=text(getString(R.string.ui_blocked_label),20);bold(blockedLabel);blockedLabel.setGravity(Gravity.START);
        blockedRow.addView(blockedLabel,new LinearLayout.LayoutParams(0,-2,1f));
        activityCount=text("",28);bold(activityCount);blockedRow.addView(activityCount);activityStats.addView(blockedRow);
        activitySessionSummary=text("",18);activitySessionSummary.setGravity(Gravity.START);activityStats.addView(activitySessionSummary);
        lifetimeAdvertisingWarning=text("",14);lifetimeAdvertisingWarning.setGravity(Gravity.START);
        lifetimeAdvertisingWarning.setTextColor(getColor(R.color.pepouze_error));
        lifetimeAdvertisingWarning.setVisibility(View.GONE);activityStats.addView(lifetimeAdvertisingWarning);
        protectionHelp(activityStats,R.string.ui_home_no_history);
        LinearLayout countingNotes=new BrandUi.Section(activity,R.string.ui_counting_notes,R.drawable.ic_pepouze_activity).body;
        protectionHelp(countingNotes,R.string.ui_activity_count_help);
        protectionHelp(countingNotes,R.string.ui_lifetime_advertising_help);
        BrandUi.heading(activity,R.string.ui_activity_tools);
        LinearLayout diagnosticCard=BrandUi.card(activity,R.color.pepouze_surface);
        protectionHelp(diagnosticCard,R.string.ui_activity_diagnostic_help);
        diagnosticButton=button(diagnosticCard,getString(R.string.ui_diagnostic),this::diagnostic,R.drawable.ic_pepouze_activity,false);
        if(BuildConfig.DEBUG){
            LinearLayout testsCard=BrandUi.card(activity,R.color.pepouze_surface);
            protectionHelp(testsCard,R.string.ui_activity_tests_help);
            button(testsCard,getString(R.string.ui_test_center),this::openTests,R.drawable.ic_pepouze_tests,false);
        }

    }
    private void buildSettings(LinearLayout preferences,Bundle b){
        BrandUi.heading(preferences,R.string.ui_tab_settings);
        BrandUi.heading(preferences,R.string.ui_protection_options_group);
        settingsAds=protectionSwitch(preferences,R.string.experimental_advertising_heading,settingsAdsStatus=text("",16),this::requestAdvertisingChoice);
        settingsThreats=protectionSwitch(preferences,R.string.ui_security_status,settingsThreatsStatus=text("",16),this::requestSecurityChoice);
        button(preferences,getString(R.string.ui_advanced_protection),()->selectTab(MainTab.PROTECTION),R.drawable.ic_pepouze_shield,false);
        button(preferences,getString(R.string.ui_domains),this::exceptions,R.drawable.ic_pepouze_filter,false);
        button(preferences,getString(R.string.ui_filter_settings),()->selectTab(MainTab.PROTECTION),R.drawable.ic_pepouze_apps,false);
        button(preferences,getString(R.string.ui_home_security),this::deviceSecurity,R.drawable.ic_pepouze_shield,false);
        BrandUi.Section updatesSection=new BrandUi.Section(preferences,R.string.ui_updates,R.drawable.ic_pepouze_filter);
        LinearLayout updatesCard=updatesSection.body;
        protectionHelp(updatesCard,R.string.ui_settings_updates_help);
        button(updatesCard,getString(R.string.ui_refresh),()->{RefreshJob.manual(this);refreshSoon();},R.drawable.ic_pepouze_filter,false);
        settingsInstall=button(updatesCard,getString(R.string.ui_install),this::installUpdate,0,false);
        settingsInstall.setVisibility(View.GONE);
        details=text("",14);details.setGravity(Gravity.START);details.setTextColor(getColor(R.color.pepouze_onsurfacevariant));updatesCard.addView(details);

        BrandUi.heading(preferences,R.string.ui_personalization_group);
        button(preferences,getString(R.string.ui_appearance_title),this::chooseAppearance,R.drawable.ic_pepouze_appearance,false);
        button(preferences,getString(R.string.ui_settings_notifications_title),this::openNotificationSettings,R.drawable.ic_pepouze_bell,false);
        protectionHelp(preferences,R.string.ui_settings_notifications_help);
        BrandUi.heading(preferences,R.string.support_title);
        LinearLayout support=BrandUi.card(preferences,R.color.pepouze_surface);
        button(support,getString(R.string.welcome_reopen),()->showWelcome(false),0,false);
        button(support,getString(R.string.support_bug),()->supportMail(true),0,false);
        button(support,getString(R.string.support_suggestion),()->supportMail(false),0,false);
        protectionHelp(support,R.string.support_privacy);
        advancedSettings=new BrandUi.Section(preferences,R.string.ui_advanced_settings,R.drawable.ic_pepouze_settings);
        LinearLayout advanced=advancedSettings.body;

        button(advanced,getString(R.string.ui_stop_durable),this::stopDurably,R.drawable.ic_pepouze_shield,false);
        BrandUi.heading(preferences,R.string.ui_information_group);
        settings=new BrandUi.Section(preferences,R.string.ui_settings_about_title,R.drawable.ic_pepouze_settings);
        LinearLayout options=settings.body;
        TextView version=text(getString(R.string.brand_version,BuildConfig.VERSION_NAME),16);bold(version);version.setGravity(Gravity.START);options.addView(version);
        protectionHelp(options,R.string.brand_slogan);
        protectionHelp(options,R.string.ui_settings_about_help);
        protectionHelp(options,R.string.about_developer);
        protectionHelp(options,R.string.about_test);
        BrandUi.heading(options,R.string.ui_settings_privacy_title);
        protectionHelp(options,R.string.ui_settings_privacy_help);
        protectionHelp(options,H4Admission.routeEnabled((BuildConfig.DEBUG || BuildConfig.LEAN_QUALIFICATION) && BuildConfig.VPN_RECIPE_ROUTE)
                ?R.string.ui_dns_privacy_protective:R.string.ui_dns_privacy_standard);
        protectionHelp(options,R.string.brand_limits);
        button(options,getString(R.string.about_sources),this::showSources,0,false);
        if(b!=null){
            settings.setExpanded(b.getBoolean("settings_open"));
            advancedSettings.setExpanded(b.getBoolean("advanced_open"));
        }
    }
    /** The switch shows the saved choice; the line under its name shows the observed state. */
    private Switch protectionSwitch(LinearLayout parent,int title,TextView state,java.util.function.Consumer<Boolean> request){
        LinearLayout row=new LinearLayout(this);row.setGravity(Gravity.CENTER_VERTICAL);row.setPadding(0,dp(8),0,dp(8));
        LinearLayout words=new LinearLayout(this);words.setOrientation(LinearLayout.VERTICAL);
        TextView name=text(getString(title),22);bold(name);name.setGravity(Gravity.START);name.setPadding(0,0,0,0);words.addView(name);
        state.setGravity(Gravity.START);state.setPadding(0,0,dp(12),0);state.setTextColor(getColor(R.color.pepouze_onsurfacevariant));words.addView(state);
        row.addView(words,new LinearLayout.LayoutParams(0,-2,1f));
        Switch control=new Switch(this);control.setContentDescription(getString(title));control.setSaveEnabled(false);
        control.setMinimumHeight(dp(56));control.setMinimumWidth(dp(64));control.setSwitchMinWidth(dp(56));
        control.setGravity(Gravity.CENTER_VERTICAL|Gravity.END);
        control.setOnClickListener(v->request.accept(control.isChecked()));
        row.addView(control,new LinearLayout.LayoutParams(-2,-2));parent.addView(row,new LinearLayout.LayoutParams(-1,-2));
        return control;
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
                command.advertisingFailure!=null?R.string.experimental_security_failed:advertisingMessage);
        setIfChanged(settingsThreatsStatus,command.busy==SecurityChoiceCommand.Layer.SECURITY?R.string.experimental_security_pending:
                command.securityFailure!=null?R.string.experimental_security_failed:securityMessage);
    }
    private void showSources(){
        if(!resumed||isFinishing()||isDestroyed())return;
        StringBuilder text=new StringBuilder(getString(R.string.about_sources_intro));
        text.append("\n\n").append(getString(R.string.about_components));
        text.append("\n\n").append(getString(R.string.about_font)).append("\n\n").append(fontLicence());
        text.append("\n\n").append(getString(R.string.about_rights_scope));
        text.append("\n\n").append(getString(R.string.about_dns_providers));
        text.append("\n\n").append(getString(R.string.about_source_code));
        try(java.io.InputStream in=getAssets().open("ADS-ATTRIBUTION.txt")){
            java.io.ByteArrayOutputStream bytes=new java.io.ByteArrayOutputStream();
            byte[] buffer=new byte[4096];int n;
            while((n=in.read(buffer))!=-1){
                if(bytes.size()+n>65536)throw new java.io.IOException("notice too large");
                bytes.write(buffer,0,n);
            }
            if(bytes.size()==0)throw new java.io.IOException("empty notice");
            text.append("\n\n").append(getString(R.string.about_adaway_source))
                .append("\n\n").append(new String(bytes.toByteArray(),java.nio.charset.StandardCharsets.UTF_8));
        }catch(java.io.FileNotFoundException absent){
            text.append("\n\n").append(getString(R.string.about_no_adaway_notice));
        }catch(java.io.IOException unavailable){
            text.append("\n\n").append(getString(R.string.about_notice_unavailable));
        }
        new AlertDialog.Builder(this).setTitle(R.string.about_sources).setMessage(text)
                .setNeutralButton("Notices Rust",(d,w)->showRustNotices())
                .setPositiveButton(R.string.support_close,null).show();
    }
    private String fontLicence(){
        try(java.io.InputStream in=getResources().openRawResource(R.raw.gabarito_ofl)){
            java.io.ByteArrayOutputStream bytes=new java.io.ByteArrayOutputStream();byte[] buffer=new byte[4096];int n;
            while((n=in.read(buffer))!=-1)bytes.write(buffer,0,n);
            return new String(bytes.toByteArray(),java.nio.charset.StandardCharsets.UTF_8);
        }catch(java.io.IOException unavailable){return getString(R.string.about_notice_unavailable);}
    }
    private void showRustNotices(){
        if(!resumed||isFinishing()||isDestroyed())return;
        try(java.io.InputStream in=getAssets().open("RUST-NOTICES.txt")){
            java.io.ByteArrayOutputStream bytes=new java.io.ByteArrayOutputStream();
            byte[] buffer=new byte[4096];int n;
            while((n=in.read(buffer))!=-1){
                if(bytes.size()+n>2097152)throw new java.io.IOException("notice too large");
                bytes.write(buffer,0,n);
            }
            if(bytes.size()==0)throw new java.io.IOException("empty notice");
            // A paginated text view avoids laying out the entire inventory at once.
            String notices=new String(bytes.toByteArray(),java.nio.charset.StandardCharsets.UTF_8);
            showRustNoticePage(notices,0);
        }catch(java.io.IOException unavailable){
            new AlertDialog.Builder(this).setTitle(R.string.about_sources)
                    .setMessage(R.string.about_notice_unavailable)
                    .setPositiveButton(R.string.support_close,null).show();
        }
    }
    private void showRustNoticePage(String notices,int start){
        if(!resumed||isFinishing()||isDestroyed())return;
        int end=Math.min(start+12000,notices.length());
        if(end<notices.length()&&Character.isHighSurrogate(notices.charAt(end-1)))end--;
        final int next=end;
        AlertDialog.Builder builder=new AlertDialog.Builder(this)
                .setTitle(R.string.about_sources)
                .setMessage(notices.substring(start,end))
                .setNegativeButton(R.string.support_close,null);
        if(start>0)builder.setNeutralButton("Précédent",(d,w)->{
            int previous=0;
            while(previous<start){
                int boundary=Math.min(previous+12000,notices.length());
                if(boundary<notices.length()&&Character.isHighSurrogate(notices.charAt(boundary-1)))boundary--;
                if(boundary>=start)break;
                previous=boundary;
            }
            showRustNoticePage(notices,previous);
        });
        if(next<notices.length())builder.setPositiveButton("Suite",(d,w)->showRustNoticePage(notices,next));
        builder.show();
    }
    private AlertDialog welcomeDialog;
    private static final String SUPPORT_EMAIL="pepouz.app@gmail.com";
    private View welcomeHeader(){
        LinearLayout header=new LinearLayout(this);header.setOrientation(LinearLayout.VERTICAL);
        FaceView smile=new FaceView(this,true);smile.show(VisageLook.ACTIVE,false);header.addView(smile,new LinearLayout.LayoutParams(-1,-2));
        TextView title=text(getString(R.string.welcome_title),30);stateHeading(title);title.setGravity(Gravity.START);
        title.setPadding(dp(24),dp(20),dp(24),0);header.addView(title);
        return header;
    }
    private void showWelcome(boolean first){
        if(isFinishing()||isDestroyed()||(welcomeDialog!=null&&welcomeDialog.isShowing()))return;
        if(first&&getSharedPreferences("bp",0).getBoolean("welcome_v3_seen",false))return;
        AlertDialog dialog=new AlertDialog.Builder(this)
                .setCustomTitle(welcomeHeader()).setMessage(getString(R.string.brand_slogan)+"\n\n"+getString(R.string.welcome_message))
                .setPositiveButton(first?R.string.welcome_activate:R.string.welcome_done,(d,w)->{
                    if(first){getSharedPreferences("bp",0).edit().putBoolean("welcome_v3_seen",true).apply();
                        if(resumed&&!isFinishing()&&!isDestroyed()&&!DnsVpn.active&&!DnsVpn.recovering){selectTab(MainTab.HOME);toggleVpn();}
                    }
                }).create();
        dialog.setOnDismissListener(d->{if(welcomeDialog==dialog)welcomeDialog=null;});
        welcomeDialog=dialog;
        dialog.show();
        // Same native dialog and actions, dressed like the rest of the application.
        TextView message=dialog.findViewById(android.R.id.message);
        if(message!=null){message.setTypeface(BrandUi.font(this,false));message.setTextSize(17);message.setTextColor(getColor(R.color.pepouze_onsurface));}
        Button go=dialog.getButton(AlertDialog.BUTTON_POSITIVE);
        BrandUi.paint(go,getColor(R.color.pepouze_primary),getColor(R.color.pepouze_onprimary));
        go.setTypeface(BrandUi.font(this,true));go.setTextSize(18);go.setMinHeight(dp(56));go.setPadding(dp(24),dp(8),dp(24),dp(8));
        // Room comes from the bar, not from the button: a margin inside this native bar clips the button.
        if(go.getParent() instanceof LinearLayout){
            LinearLayout bar=(LinearLayout)go.getParent();bar.setBaselineAligned(false);bar.setPadding(dp(16),dp(12),dp(16),dp(16));
        }
    }
    private void supportMail(boolean bug){
        if(!resumed||isFinishing()||isDestroyed())return;
        String subject=getString(bug?R.string.support_bug_subject:R.string.support_suggestion_subject);
        String body=bug?getString(R.string.support_bug_body,BuildConfig.VERSION_NAME,Build.VERSION.RELEASE,Build.MODEL)
                :getString(R.string.support_suggestion_body,BuildConfig.VERSION_NAME);
        Uri uri=Uri.parse("mailto:"+SUPPORT_EMAIL+"?subject="+Uri.encode(subject)+"&body="+Uri.encode(body));
        try{startActivity(new Intent(Intent.ACTION_SENDTO,uri));}
        catch(ActivityNotFoundException|SecurityException failure){
            String draft=SUPPORT_EMAIL+"\n"+subject+"\n\n"+body;
            new AlertDialog.Builder(this).setTitle(bug?R.string.support_bug:R.string.support_suggestion)
                .setMessage(getString(R.string.support_no_mail)+"\n\n"+draft)
                .setNegativeButton(R.string.support_close,null)
                .setPositiveButton(R.string.support_copy,(d,w)->{
                    ClipboardManager clipboard=getSystemService(ClipboardManager.class);
                    if(clipboard!=null){clipboard.setPrimaryClip(ClipData.newPlainText(subject,draft));
                        Toast.makeText(this,R.string.support_copied,Toast.LENGTH_SHORT).show();}
                }).show();
        }
    }
    private void openTests(){
        if(!BuildConfig.DEBUG)return;
        if(!resumed||selectedTab!=MainTab.ACTIVITY||isFinishing()||isDestroyed())return;
        startActivity(new Intent(this,TestCenterActivity.class));
    }
    private LinearLayout page(FrameLayout host,MainTab tab,int id){
        ScrollView scroll=new ScrollView(this);
        LinearLayout content=BrandUi.content(scroll);scroll.setId(id);
        if(Build.VERSION.SDK_INT>=28){
            int[] titles={R.string.ui_tab_home,R.string.ui_tab_protection,R.string.ui_tab_activity,R.string.ui_tab_settings};
            scroll.setAccessibilityPaneTitle(getText(titles[tab.ordinal()]));
        }
        if(tab!=MainTab.HOME){
            FaceView eyes=new FaceView(this,true);peeks.add(eyes);
            LinearLayout.LayoutParams band=new LinearLayout.LayoutParams(-1,-2);
            band.setMargins(-content.getPaddingLeft(),-content.getPaddingTop(),-content.getPaddingRight(),dp(8));content.addView(eyes,band);
        }
        scroll.setVisibility(View.GONE);pages[tab.ordinal()]=scroll;
        host.addView(scroll,new FrameLayout.LayoutParams(-1,-1));
        return content;
    }
    /** One explicit destination on Home; visible back action on each secondary page. */
    private void addPageNavigation(LinearLayout page,int label,int icon,MainTab target,int gravity){
        Button action=button(page,getString(label),()->selectTab(target),icon,false);
        action.setMinimumWidth(dp(48));action.setMinWidth(dp(48));
        LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-2,-2);
        lp.gravity=gravity;lp.bottomMargin=dp(8);action.setLayoutParams(lp);
    }
    private void buildBottomNavigation(LinearLayout root){
        LinearLayout bar=new LinearLayout(this);bar.setOrientation(LinearLayout.HORIZONTAL);navigationBar=bar;
        bar.setPadding(dp(16),0,dp(16),dp(4));
        MainTab[] tabs={MainTab.HOME,MainTab.ACTIVITY,MainTab.SETTINGS};
        int[] labels={R.string.ui_tab_home,R.string.ui_tab_activity,R.string.ui_tab_settings};
        for(int i=0;i<tabs.length;i++){
            MainTab target=tabs[i];
            Button action=button(bar,getString(labels[i]),()->selectTab(target),0,false);
            action.setMinimumWidth(0);action.setMinWidth(0);action.setGravity(Gravity.CENTER);
            action.setTextSize(16);action.setPadding(dp(4),dp(8),dp(4),dp(8));
            action.setLayoutParams(new LinearLayout.LayoutParams(0,-2,1f));
            mainNav[i]=action;
        }
        root.addView(bar,new LinearLayout.LayoutParams(-1,-2));
    }
    private void refreshBottomNavigation(){
        int selected=selectedTab==MainTab.HOME?0:selectedTab==MainTab.ACTIVITY?1:2;
        // Home is entirely in the colour of the state; other pages only borrow it for their band.
        boolean onFace=selectedTab==MainTab.HOME&&shownLook!=null;
        int ground=getColor(onFace?shownLook.bg:R.color.pepouze_background),ink=getColor(onFace?shownLook.ink:R.color.pepouze_onsurface);
        navigationBar.setBackgroundColor(ground);
        if(shownLook!=null)systemBars(getColor(shownLook.bg),ground);
        for(int i=0;i<mainNav.length;i++){
            Button b=mainNav[i];b.setSelected(i==selected);
            b.setTextColor(ink);b.setTypeface(BrandUi.font(this,i==selected));
            android.graphics.drawable.GradientDrawable line=new android.graphics.drawable.GradientDrawable();
            line.setColor(i==selected?ink:0);line.setCornerRadius(dp(2));
            android.graphics.drawable.LayerDrawable mark=new android.graphics.drawable.LayerDrawable(new android.graphics.drawable.Drawable[]{line});
            mark.setLayerSize(0,dp(44),dp(4));mark.setLayerGravity(0,Gravity.BOTTOM|Gravity.CENTER_HORIZONTAL);mark.setLayerInsetBottom(0,dp(6));
            android.graphics.drawable.GradientDrawable mask=BrandUi.shape(this,R.color.pepouze_onsurface,24);
            b.setBackground(new android.graphics.drawable.RippleDrawable(android.content.res.ColorStateList.valueOf(ink&0xffffff|0x26000000),mark,mask));
        }
    }
    private static boolean light(int color){return android.graphics.Color.luminance(color)>0.3f;}
    private void systemBars(int top,int bottom){
        Window window=getWindow();window.setStatusBarColor(top);window.setNavigationBarColor(bottom);
        View decor=window.getDecorView();int flags=decor.getSystemUiVisibility(),wanted=flags;
        wanted=light(top)?wanted|View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR:wanted&~View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
        wanted=light(bottom)?wanted|View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR:wanted&~View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR;
        if(wanted!=flags)decor.setSystemUiVisibility(wanted);
    }
    /** Colour and expression only. Words and actions are decided separately in render(). */
    private void applyLook(){
        boolean changed=shownLook!=null&&shownLook!=look;shownLook=look;
        int bg=getColor(look.bg),ink=getColor(look.ink);
        pages[MainTab.HOME.ordinal()].setBackgroundColor(bg);hero.setSurfaceColor(look.bg);
        for(TextView v:new TextView[]{brand,homeRefreshStatus,status,statusDetail,securityStatus,homeAdvertisingStatus,homeAdvertisingCount,homeCountLabel,exceptionStatus})v.setTextColor(ink);
        homePause.setColorFilter(ink);homeRefresh.setColorFilter(ink);
        face.show(look,resumed&&changed);for(FaceView eyes:peeks)eyes.show(look,resumed&&changed);
        refreshBottomNavigation();
    }
    private void chooseAppearance(){
        AppearanceMode current=AppearancePreferences.read(this);
        int[] labels={R.string.ui_appearance_system,R.string.ui_appearance_light,R.string.ui_appearance_dark};
        String[] names=new String[labels.length];for(int i=0;i<labels.length;i++)names[i]=getString(labels[i]);
        new AlertDialog.Builder(this).setTitle(R.string.ui_appearance_dialog).setSingleChoiceItems(names,current.ordinal(),(dialog,index)->{
            AppearanceMode next=AppearanceMode.values()[index];dialog.dismiss();
            if(next!=current){AppearancePreferences.write(this,next);recreate();}
        }).setNegativeButton(android.R.string.cancel,null).show();
    }
    private void primaryAction(){
        if(!protectionActionAvailable())return;
        if(displayedAction==R.string.ui_activation_button)return;
        if(displayedAction==R.string.ui_verify_protection||displayedAction==R.string.retry&&DnsVpn.active){
            if(DnsVpn.active&&DnsVpn.tcpHealth.state()==TcpHealth.State.READY&&!DnsVpn.dnsOutage){
                // A healthy tunnel with incomplete filter coverage needs a filter
                // check, not a tunnel reconstruction. Respect disabled layers.
                Rules.ChoiceView view=Rules.choiceView(this);
                if(displayedAction==R.string.retry&&view.securityRequested&&view.advertisingRequested){
                    boolean scheduled=RefreshJob.retryFilters(this);
                    Toast.makeText(this,scheduled?R.string.ui_filter_retry_scheduled:R.string.ui_filter_retry_failed,Toast.LENGTH_LONG).show();
                }
                selectTab(MainTab.PROTECTION);refreshSoon();return;
            }
            if(DnsVpn.active&&AutoStart.canResume(this)){
                try{startForegroundService(new Intent(this,DnsVpn.class).setAction(DnsVpn.RELOAD));}
                catch(RuntimeException failure){Toast.makeText(this,R.string.ui_vpn_start_failed,Toast.LENGTH_LONG).show();}
                refreshSoon();return;
            }
            if(DnsVpn.recovering)return;
        }
        // Never reinterpret a stale retry/activate tap as a request to pause.
        if(displayedAction!=R.string.pause_protection&&(DnsVpn.active||DnsVpn.recovering)){refreshSoon();return;}
        if(displayedAction==R.string.pause_protection&&!DnsVpn.active&&!DnsVpn.recovering){refreshSoon();return;}
        toggleVpn();
    }
    private void selectTab(MainTab next){
        if(next==selectedTab)return;
        ensurePage(next,null);
        // Tab departure invalidates pending UI delivery even if the user later returns.
        if(selectedTab!=null){
            if(selectedTab==MainTab.PROTECTION){appsRequest++;invalidateSecurityDelivery();}
            if(selectedTab==MainTab.ACTIVITY)diagnosticRequest++;
            if(selectedTab==MainTab.HOME||selectedTab==MainTab.SETTINGS)installRequest++;
            UiMotion.reset(pages[selectedTab.ordinal()]);
            face.stop();UiMotion.reset(protectionMascot);
            pages[selectedTab.ordinal()].setVisibility(View.GONE);
        }
        selectedTab=next;
        refreshBottomNavigation();
        if(artworkStarted)render();
        pages[next.ordinal()].setVisibility(View.VISIBLE);
        if(resumed)UiMotion.enterPage(pages[next.ordinal()]);
    }
    @Override public void onBackPressed(){
        MainTab target=selectedTab==null?null:selectedTab.backTarget();
        if(target!=null)selectTab(target);else super.onBackPressed();
    }
    @Override protected void onSaveInstanceState(Bundle out){super.onSaveInstanceState(out);out.putBoolean("built_settings",settings!=null);out.putBoolean("built_protection",protectionCard!=null);out.putBoolean("built_activity",activityCount!=null);if(settings!=null){out.putBoolean("settings_open",settings.isExpanded());out.putBoolean("advanced_open",advancedSettings.isExpanded());}if(vpnDetails!=null)out.putBoolean("vpn_details_open",vpnDetails.isExpanded());out.putString("main_tab",selectedTab.name());}
    private void protectionHelp(LinearLayout parent,int resource){
        TextView help=text(getString(resource),14);help.setGravity(Gravity.START);
        help.setTextColor(getColor(R.color.pepouze_onsurfacevariant));parent.addView(help);
    }
    private void openNotificationSettings(){
        try{startActivity(new Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE,getPackageName()));}
        catch(ActivityNotFoundException|SecurityException e){Toast.makeText(this,R.string.ui_settings_notifications_failed,Toast.LENGTH_LONG).show();}
    }
    private void openVpnSettings(){
        try{startActivity(new Intent(Settings.ACTION_VPN_SETTINGS));}
        catch(ActivityNotFoundException|SecurityException e){Toast.makeText(this,R.string.ui_protection_settings_failed,Toast.LENGTH_LONG).show();}
    }
    private boolean protectionActionAvailable(){
        return resumed&&!isFinishing()&&!isDestroyed()&&(selectedTab==MainTab.HOME||selectedTab==MainTab.PROTECTION);
    }
    private void toggleVpn(){
        if(!protectionActionAvailable())return;
        if(DnsVpn.active||DnsVpn.recovering){
            if(DnsVpn.lockdownNow()){Toast.makeText(this,R.string.ui_pause_lockdown,Toast.LENGTH_LONG).show();return;}
            new AlertDialog.Builder(this).setTitle(R.string.ui_protection_pause_title)
                .setNegativeButton(android.R.string.cancel,null)
                .setItems(new String[]{"5 minutes","15 minutes","30 minutes","60 minutes"},(d,w)->{
                    final int minutes=new int[]{5,15,30,60}[w];
                    if(!protectionActionAvailable()||!(DnsVpn.active||DnsVpn.recovering))return;
                    if(DnsVpn.lockdownNow()){Toast.makeText(this,R.string.ui_pause_lockdown,Toast.LENGTH_LONG).show();return;}
                    new AlertDialog.Builder(this).setTitle(R.string.ui_protection_pause_title)
                        .setMessage(getString(R.string.ui_protection_pause_confirm_detail,minutes))
                        .setNegativeButton(android.R.string.cancel,null)
                        .setPositiveButton(R.string.pause_protection,(confirm,ignored)->{
                            if(!protectionActionAvailable()||!(DnsVpn.active||DnsVpn.recovering))return;
                            if(DnsVpn.lockdownNow()){Toast.makeText(this,R.string.ui_pause_lockdown,Toast.LENGTH_LONG).show();return;}
                            if(!AutoStart.pause(this,minutes)){
                                getSharedPreferences("bp",0).edit().putString("vpn_error","Choix de protection non enregistré").apply();
                                Toast.makeText(this,R.string.ui_boot_choice_failed,Toast.LENGTH_LONG).show();
                                // AutoStart preserves confirmed activation on a failed pause.
                            }else if(!deliverChoice()){
                                getSharedPreferences("bp",0).edit().putString("vpn_error","Reprise automatique indisponible").apply();
                                Toast.makeText(this,R.string.ui_vpn_start_failed,Toast.LENGTH_LONG).show();
                                // Cancel the pause request when delivery was not confirmed.
                                AutoStart.finishPause(this);
                            }
                            refreshSoon();
                        }).show();
                }).show();
        }else{
            Intent permission=android.net.VpnService.prepare(this);
            if(permission==null){startVpn();return;}
            new AlertDialog.Builder(this).setTitle(R.string.ui_protection_permission_title)
                .setMessage(R.string.ui_protection_permission_detail).setNegativeButton(android.R.string.cancel,null)
                .setPositiveButton(R.string.ui_protection_continue,(d,w)->{
                    if(!protectionActionAvailable()||DnsVpn.active||DnsVpn.recovering)return;
                    Intent current=android.net.VpnService.prepare(this);
                    if(current!=null)startActivityForResult(current,10);else startVpn();
                }).show();
        }
        refreshSoon();
    }
    private boolean deliverChoice(){
        try{return startForegroundService(new Intent(this,DnsVpn.class).setAction(DnsVpn.USER_CHOICE))!=null;}
        catch(RuntimeException unavailable){return false;}
    }
    private void stopDurably(){
        if(!resumed||selectedTab!=MainTab.SETTINGS||!advancedSettings.isExpanded()||isFinishing()||isDestroyed())return;
        if(DnsVpn.lockdownNow()){Toast.makeText(this,R.string.ui_pause_lockdown,Toast.LENGTH_LONG).show();return;}
        new AlertDialog.Builder(this).setTitle(R.string.ui_stop_durable_title).setMessage(R.string.ui_stop_durable_detail)
            .setNegativeButton(android.R.string.cancel,null).setPositiveButton(R.string.ui_stop_durable_action,(d,w)->{
                if(!resumed||selectedTab!=MainTab.SETTINGS||!advancedSettings.isExpanded()||isFinishing()||isDestroyed())return;
                if(DnsVpn.lockdownNow()){Toast.makeText(this,R.string.ui_pause_lockdown,Toast.LENGTH_LONG).show();return;}
                boolean saved=AutoStart.remember(this,false);
                DnsVpn.stopNow(this);
                SharedPreferences.Editor error=getSharedPreferences("bp",0).edit();
                if(saved){error.remove("vpn_error").apply();Notifications.protectionEvent(this,false); }
                else{error.putString("vpn_error","Choix de protection non enregistré").apply();Toast.makeText(this,R.string.ui_boot_choice_failed,Toast.LENGTH_LONG).show();}
                refreshSoon();
            }).show();
    }
    private void startVpn(){
        if(!AutoStart.remember(this,true)){getSharedPreferences("bp",0).edit().putString("vpn_error","Choix de protection non enregistré").apply();Toast.makeText(this,R.string.ui_boot_choice_failed,Toast.LENGTH_LONG).show();return;}
        if(!deliverChoice()){getSharedPreferences("bp",0).edit().putString("vpn_error","Démarrage automatique indisponible").apply();Toast.makeText(this,R.string.ui_vpn_start_failed,Toast.LENGTH_LONG).show();return;}
        Notifications.clearProtectionEvent(this);refreshSoon();maybeAskNotifications();
    }
    private void maybeAskNotifications(){
        SharedPreferences prefs=getSharedPreferences("bp",0);
        if(Build.VERSION.SDK_INT>=33&&checkSelfPermission("android.permission.POST_NOTIFICATIONS")!=PackageManager.PERMISSION_GRANTED&&!prefs.getBoolean("notifications_prompted",false)){
            prefs.edit().putBoolean("notifications_prompted",true).apply();
            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"},11);
        }
    }
    @Override protected void onActivityResult(int r,int c,Intent d){super.onActivityResult(r,c,d);if(r==10&&c==RESULT_OK&&!isFinishing()&&!isDestroyed()&&!DnsVpn.active&&!DnsVpn.recovering)startVpn();}
    @Override protected void onStart(){super.onStart();artworkStarted=true;render();}
    @Override protected void onResume(){super.onResume();resumed=true;
        if(!DnsVpn.active&&!DnsVpn.recovering&&AutoStart.hasPause(this)&&AutoStart.canResume(this))deliverChoice();
        refreshSoon();
        if(retainedException==null)showWelcome(true);
        ExceptionInput.EditorState restore=retainedException;retainedException=null;
        if(restore!=null&&selectedTab==MainTab.SETTINGS&&!isFinishing()&&!isDestroyed()){
            String saved=getSharedPreferences("bp",0).getString("exceptions","");
            if(restore.matches(saved,Rules.currentExceptionEdit()))openExceptions(restore);
            else Toast.makeText(this,R.string.ui_domain_restore_conflict,Toast.LENGTH_LONG).show();
        }
    }
    @Override protected void onPause(){resumed=false;if(securityExceptionDialog!=null)securityExceptionDialog.dismiss();appsRequest++;installRequest++;diagnosticRequest++;h.removeCallbacks(tick);
        for(ScrollView page:pages)UiMotion.reset(page);
        face.stop();for(FaceView eyes:peeks)eyes.stop();UiMotion.reset(protectionMascot);super.onPause();}
    @Override protected void onStop(){if(protectionMascot!=null){protectionMascot.setImageDrawable(null);protectionMascot.setTag(null);}artworkStarted=false;super.onStop();}
    private static String refreshStatus(android.content.SharedPreferences prefs){
        String value=prefs.getString("refresh_status","");
        // Historical queued status did not establish absence of connectivity.
        return "En attente de connexion Internet…".equals(value)?"Dernière vérification programmée, résultat non confirmé.":value;
    }
    private void render(){
        boolean active=DnsVpn.active,recovering=DnsVpn.recovering;
        android.content.SharedPreferences prefs=getSharedPreferences("bp",0);
        long t=prefs.getLong("filters",0);String error=prefs.getString("vpn_error","");
        boolean running=active||recovering;
        int pauseLabel=running?R.string.pause_protection:R.string.enable_protection;
        if(!android.text.TextUtils.equals(homePause.getContentDescription(),getText(pauseLabel))){
            homePause.setContentDescription(getText(pauseLabel));
            homePause.setImageResource(running?R.drawable.ic_pepouze_pause:R.drawable.ic_pepouze_play);
        }
        Rules.ChoiceView choiceView=Rules.choiceView(this);
        SecurityRulePublication.State actualSecurity=choiceView.actual;
        String signedError=choiceView.advertisingRequested?Rules.maintenanceError(prefs,"signed_advertising_checked"):"";
        String securityRenewalError=choiceView.securityRequested&&Rules.hasConfiguredSecurityFeed()?Rules.maintenanceError(prefs,"signed_security_checked"):"";
        String manualStatus=refreshStatus(prefs);
        if("Vérification terminée".equals(manualStatus)||manualStatus.startsWith("Vérification incomplète")){
            String filterResult=actualSecurity.advertisingProtection==SecurityRulePublication.AdvertisingProtection.LEGACY?prefs.getString("filter_status",""):signedError;
            String appResult=prefs.getString("apk_status","");
            if(!filterResult.isEmpty())manualStatus+="\nDernier état des filtres : "+filterResult;
            if(!appResult.isEmpty())manualStatus+="\nDernier état de l’application : "+appResult;
        }
        setIfChanged(homeRefreshStatus,manualStatus);
        homeRefreshStatus.setVisibility(manualStatus.isEmpty()?View.GONE:View.VISIBLE);
        TcpHealth.State tcp=DnsVpn.tcpHealth.state();
        HomeUiState state=HomeUiState.resolve(active,recovering,tcp,!error.isEmpty(),DnsVpn.dnsOutage);
        // A ready tunnel alone is not enough for the positive overall indicator.
        boolean full=state.full();
        boolean securityWriteFailed=Rules.securityExceptionsWriteFailed(),securityPending=Rules.securityExceptionsPending();
        boolean securityBusy=SECURITY_EXCEPTION_BUSY.get();
        boolean settled=choiceView.stable&&!choiceView.securityMismatch()&&!choiceView.advertisingMismatch()
                &&!securityPending&&!securityWriteFailed&&!securityBusy;
        boolean remoteSecurity=choiceView.securityRequested&&DnsVpn.protectiveRouteConfigured();
        boolean localSecurity=actualSecurity.protection==SecurityRulePublication.Protection.ACTIVE;
        HomeUiState.Coverage coverage=state.coverage(settled,actualSecurity.loaded,actualSecurity.advertisingActive(),
                HomeUiState.securityCoverage(localSecurity,H4Admission.APPROVED_ROUTE,remoteSecurity));
        boolean both=coverage==HomeUiState.Coverage.BOTH;
        int bg=both?R.color.pepouze_primarycontainer:R.color.pepouze_surface;
        final int fg, mascotId;
        switch(state.displayTone(coverage)){
            case ACTIVE: fg=R.color.pepouze_onprimarycontainer;mascotId=R.drawable.pepouz_active;break;
            case WARNING: fg=R.color.pepouz_status_warning_text;mascotId=R.drawable.pepouz_warning;break;
            case ERROR: fg=R.color.pepouze_error;mascotId=R.drawable.pepouz_error;break;
            case INFO: fg=R.color.pepouze_status_info_ink;mascotId=R.drawable.pepouz_initializing;break;
            case PAUSED: fg=R.color.pepouze_onsurface;mascotId=R.drawable.pepouz_disabled;break;
            default: throw new AssertionError(state);
        }
        look=VisageLook.of(state,coverage);boolean repaint=look!=shownLook||heroBackground!=bg||heroText!=fg;
        if(heroBackground!=bg){hero.setSurfaceColor(bg);if(protectionCard!=null)protectionCard.setSurfaceColor(bg);heroBackground=bg;}
        if(heroText!=fg){status.setTextColor(getColor(fg));if(protectionTitle!=null)protectionTitle.setTextColor(getColor(fg));int detailColor=getColor(both?R.color.pepouze_onprimarycontainer:R.color.pepouze_onsurface);statusDetail.setTextColor(detailColor);if(protectionDetail!=null)protectionDetail.setTextColor(detailColor);securityStatus.setTextColor(detailColor);homeAdvertisingStatus.setTextColor(detailColor);heroText=fg;}
        if(repaint)applyLook();
        int title,description;
        switch(state){
            case ACTIVE: title=R.string.protection_active;description=R.string.brand_active_detail;break;
            case DNS_OUTAGE_UDP_ONLY: title=R.string.dns_outage_udp_only;description=R.string.dns_outage_udp_detail;break;
            case DNS_OUTAGE: title=R.string.dns_outage;description=R.string.dns_outage_detail;break;
            case DEGRADED: title=R.string.tcp_degraded;description=R.string.tcp_degraded_detail;break;
            case INCIDENT: title=R.string.error_title;description=R.string.brand_error_detail;break;
            case STARTING: title=R.string.tcp_starting;description=R.string.ui_starting_detail;break;
            case RECONNECTING: title=R.string.protection_reconnecting;description=R.string.brand_reconnecting_detail;break;
            case TRANSITION: title=R.string.ui_filters_checking;description=R.string.ui_filters_checking_detail;break;
            default: title=R.string.protection_inactive;description=R.string.brand_pause_detail;break;
        }
        boolean temporaryPause=!active&&!recovering&&error.isEmpty()&&AutoStart.remaining(this)>0;
        if(temporaryPause){title=R.string.ui_pause_active;description=R.string.ui_pause_resume_detail;}
        if(full){
            switch(coverage){
                case BOTH:title=R.string.ui_filters_active;description=R.string.ui_protection_normal;break;
                case PARTIAL:title=R.string.ui_filters_partial;description=R.string.ui_filters_partial_detail;break;
                case NONE:title=R.string.error_title;description=R.string.experimental_no_filter_detail;break;
                default:title=R.string.ui_filters_checking;description=R.string.ui_filters_checking_detail;break;
            }
        }
        if(full&&(securityPending||securityWriteFailed))description=securityWriteFailed?R.string.ui_security_exceptions_write_failed:R.string.ui_security_exceptions_pending;
        // Whole-app exclusions bypass the VPN; security domain exceptions bypass only
        // that layer. In the affirmative state, retain a short limitation if either applies.
        boolean excludedApps=DnsVpn.excludedAppsApplied;
        boolean securityExceptionsApplied=actualSecurity.index.hasSecurityExceptions();
        if(both&&securityExceptionsApplied)description=excludedApps?R.string.ui_security_and_app_exceptions_active:R.string.ui_security_exceptions_active;
        else if(both&&excludedApps)description=R.string.brand_active_detail;
        setIfChanged(status,title);
        if(temporaryPause){
            long minutes=Math.max(1,(AutoStart.remaining(this)+59_999L)/60_000L);
            setIfChanged(statusDetail,"Reprise automatique prévue dans "+minutes+(minutes==1?" minute":" minutes")+", si Android le permet.");
        }else setIfChanged(statusDetail,description);
        int detailVisibility=View.VISIBLE;
        if(statusDetail.getVisibility()!=detailVisibility)statusDetail.setVisibility(detailVisibility);
        if(protectionTitle!=null){setIfChanged(protectionTitle,title);setIfChanged(protectionDetail,description);}
        int advertisingMessage=!actualSecurity.loaded?R.string.experimental_advertising_wait:
                !actualSecurity.advertisingEnabled?R.string.experimental_advertising_off:
                !actualSecurity.advertisingActive()?R.string.ui_advertising_unavailable:
                full&&choiceView.stable?R.string.experimental_advertising_on:R.string.experimental_advertising_unconfirmed;
        if(selectedTab==MainTab.PROTECTION&&advertisingStatus!=null&&actualSecurity.loaded)setIfChanged(advertisingStatus,advertisingMessage);
        setIfChanged(homeAdvertisingStatus,advertisingMessage);
        int securityMessage=!actualSecurity.loaded?R.string.experimental_security_not_loaded:
                actualSecurity.protection==SecurityRulePublication.Protection.DISABLED?R.string.ui_cyber_off:
                actualSecurity.protection!=SecurityRulePublication.Protection.ACTIVE?R.string.ui_cyber_unavailable:
                full&&settled?R.string.ui_cyber_on:R.string.ui_cyber_unconfirmed;
        if(remoteSecurity&&!localSecurity&&full&&settled)
            securityMessage=H4Admission.APPROVED_ROUTE?R.string.ui_cyber_remote_configured:R.string.ui_cyber_remote_recipe;
        setIfChanged(securityStatus,securityMessage);
        // A verified full state needs no repeated status lines. Keep precise layer
        // information when coverage is incomplete and in the advanced protection page.
        int layerVisibility=View.GONE; // Per-layer detail remains on Protection, and summary warnings stay visible.
        if(securityStatus.getVisibility()!=layerVisibility)securityStatus.setVisibility(layerVisibility);
        if(homeAdvertisingStatus.getVisibility()!=layerVisibility)homeAdvertisingStatus.setVisibility(layerVisibility);
        // Hidden advanced controls are refreshed synchronously by selectTab before display.
        if(protectionCard!=null&&selectedTab==MainTab.PROTECTION){
        if(actualSecurity.loaded)
            setIfChanged(protectionSecurity,actualSecurity.homeProtectionText(full&&choiceView.stable&&!securityPending&&!securityWriteFailed&&!securityBusy));
        renderSecurityChoice(choiceView);
        if(remoteSecurity&&!localSecurity&&full&&settled)setIfChanged(protectionSecurity,securityMessage);
        if(securityExceptionButton.isEnabled()==securityBusy)securityExceptionButton.setEnabled(!securityBusy);
        int securityExceptionVisibility=securityWriteFailed||securityPending||securityBusy?View.VISIBLE:View.GONE;
        if(securityExceptionStatus.getVisibility()!=securityExceptionVisibility)securityExceptionStatus.setVisibility(securityExceptionVisibility);
        if(securityExceptionVisibility==View.VISIBLE)setIfChanged(securityExceptionStatus,securityBusy?R.string.ui_security_exceptions_saving:securityWriteFailed?R.string.ui_security_exceptions_write_failed:R.string.ui_security_exceptions_pending);
        boolean appExclusionsPending=DnsVpn.active&&!AppExclusions.current(this).equals(DnsVpn.appliedAppExclusions);
        int appExclusionVisibility=appExclusionsPending?View.VISIBLE:View.GONE;
        if(appExclusionStatus.getVisibility()!=appExclusionVisibility)appExclusionStatus.setVisibility(appExclusionVisibility);
        if(appExclusionsPending)setIfChanged(appExclusionStatus,R.string.ui_apps_pending);
        }
        int exceptionVisibility=Rules.exceptionsPending()?View.VISIBLE:View.GONE;
        if(exceptionStatus.getVisibility()!=exceptionVisibility)exceptionStatus.setVisibility(exceptionVisibility);
        if(protectionException!=null&&protectionException.getVisibility()!=exceptionVisibility)protectionException.setVisibility(exceptionVisibility);
        // Keep only the visible page's artwork attached. Refresh before showing a tab.
        boolean homeArt=artworkStarted&&selectedTab==MainTab.HOME;
        boolean protectionArt=artworkStarted&&selectedTab==MainTab.PROTECTION;
        // The face is drawn, not loaded: applyLook changes it once per real state change.
        if(!homeArt)face.stop();
        if(protectionArt&&protectionMascot!=null){
            if(!Integer.valueOf(mascotId).equals(protectionMascot.getTag())){
                boolean changed=protectionMascot.getTag()!=null;
                UiMotion.reset(protectionMascot);protectionMascot.setImageResource(mascotId);protectionMascot.setTag(mascotId);
                if(resumed&&changed)UiMotion.statusChanged(protectionMascot);
            }
        }else if(protectionMascot!=null&&protectionMascot.getDrawable()!=null){
            UiMotion.reset(protectionMascot);protectionMascot.setImageDrawable(null);protectionMascot.setTag(null);
        }
        displayedAction=temporaryPause?R.string.ui_resume_now:state==HomeUiState.STARTING||state==HomeUiState.RECONNECTING?R.string.ui_activation_button:state==HomeUiState.TRANSITION?R.string.ui_verify_protection:state.warning()||coverage==HomeUiState.Coverage.PARTIAL||coverage==HomeUiState.Coverage.NONE?R.string.retry:full&&!both?R.string.ui_verify_protection:active?R.string.pause_protection:R.string.enable_protection;
        // The header shortcut stays only when pausing is possible but is not already the main action.
        show(homePause,running&&displayedAction!=R.string.pause_protection);
        setIfChanged(toggle,displayedAction);boolean ready=displayedAction!=R.string.ui_activation_button;
        if(repaint||toggle.isEnabled()!=ready){toggle.setEnabled(ready);BrandUi.paint(toggle,getColor(look.ink),getColor(look.bg));}
        if(protectionToggle!=null){setIfChanged(protectionToggle,displayedAction);protectionToggle.setEnabled(toggle.isEnabled());}
        // Lifetime advertising decisions are separate from the technical session counter.
        AdvertisingCounter counter=((PepouzeApp)getApplication()).advertisingCounter();
        long lifetimeAdvertising=counter.total();
        if(lifetimeAdvertising!=lastAdvertisingCount){
            homeAdvertisingCount.show(lifetimeAdvertising);
            lastAdvertisingCount=lifetimeAdvertising;
        }
        if(activityCount!=null&&selectedTab==MainTab.ACTIVITY){
        if(lifetimeAdvertising!=lastActivityLifetime){
            activityLifetime.show(lifetimeAdvertising);
            lastActivityLifetime=lifetimeAdvertising;
        }
        int warningVisibility=counter.storageHealthy()?View.GONE:View.VISIBLE;
        if(lifetimeAdvertisingWarning.getVisibility()!=warningVisibility)lifetimeAdvertisingWarning.setVisibility(warningVisibility);
        if(warningVisibility==View.VISIBLE)setIfChanged(lifetimeAdvertisingWarning,lifetimeAdvertising<0?R.string.ui_lifetime_advertising_unavailable:R.string.ui_lifetime_advertising_save_failed);
        // A missing session is not an observed zero.
        NetworkDiagnostics activityStats=DnsVpn.diagnostics;
        // One aggregate snapshot: the counter and summary must describe the same observation.
        NetworkDiagnostics.PassiveTotals session=activityStats.hasTunnel()?activityStats.passiveTotals():null;
        long blocked=session==null?-1:session.blocked;
        if(blocked!=lastBlocked){setIfChanged(activityCount,blocked<0?getString(R.string.ui_count_missing):getString(R.string.ui_count_value,blocked));lastBlocked=blocked;}
        setIfChanged(activityScope,blocked<0?R.string.ui_no_tunnel:active?R.string.ui_current_tunnel:R.string.ui_last_tunnel);
        long total=session==null?-1:session.total,failed=session==null?-1:session.failed;
        if(total!=lastSessionTotal||blocked!=lastSessionBlocked||failed!=lastSessionFailed){
            setIfChanged(activitySessionSummary,session==null?getString(R.string.ui_session_unavailable):getString(R.string.ui_session_rest,session.total,session.failed));
            sessionBar.show(total,blocked,failed);
            lastSessionTotal=total;lastSessionBlocked=blocked;lastSessionFailed=failed;
        }
        }
        if(details!=null&&selectedTab==MainTab.SETTINGS){
        renderSettingsChoices(choiceView,advertisingMessage,securityMessage);
        String refresh=refreshStatus(prefs),filter=actualSecurity.advertisingProtection==SecurityRulePublication.AdvertisingProtection.LEGACY?prefs.getString("filter_status",""):signedError,apkStatus=prefs.getString("apk_status","");
        if(!securityRenewalError.isEmpty())filter+=(filter.isEmpty()?"":"\n")+"Liste de sécurité : "+securityRenewalError;
        // Scheduling problems are independent of the last authenticated renewal.
        for(String key:new String[]{"filter_schedule_status","security_schedule_status","initial_filter_schedule_status","apk_schedule_status"}){
            String warning=prefs.getString(key,"");
            if(!warning.isEmpty())filter+=(filter.isEmpty()?"":"\n")+warning;
        }
        long checked=actualSecurity.advertisingProtection==SecurityRulePublication.AdvertisingProtection.ACTIVE&&actualSecurity.advertisingManifest!=null?
                RefreshPlan.confirmedCheck(Rules.lastCheck(prefs,"signed_advertising_checked"),
                        Rules.lastCheck(prefs,"signed_advertising_checked_sequence"),
                        actualSecurity.advertisingManifest.sequence(),System.currentTimeMillis()):0;
        String observedFilterLabel;
        if(!actualSecurity.loaded)observedFilterLabel=getString(R.string.experimental_advertising_wait);
        else if(actualSecurity.advertisingProtection==SecurityRulePublication.AdvertisingProtection.ACTIVE&&actualSecurity.advertisingManifest!=null){
            SecurityFeedManifest manifest=actualSecurity.advertisingManifest;
            observedFilterLabel=getString(R.string.filters_signed_valid,manifest.sequence(),DateFormat.getDateTimeInstance().format(new Date(manifest.expires())));
        }else if(actualSecurity.advertisingProtection!=SecurityRulePublication.AdvertisingProtection.LEGACY)
            observedFilterLabel=getString(R.string.filters_signed_state,actualSecurity.advertisingProtection.description());
        else observedFilterLabel=t==0?getString(R.string.filters_initial):getString(R.string.filters_date,DateFormat.getDateTimeInstance().format(new Date(t)));
        boolean dateChanged=!java.util.Objects.equals(filterLabel,observedFilterLabel);
        filterLabel=observedFilterLabel;
        if(dateChanged||lastAdsCheck!=checked||!java.util.Objects.equals(lastRefreshStatus,refresh)||!java.util.Objects.equals(lastFilterStatus,filter)||!java.util.Objects.equals(lastApkStatus,apkStatus)||!java.util.Objects.equals(lastError,error)){
            java.util.ArrayList<String> lines=new java.util.ArrayList<>();lines.add(filterLabel);
            for(String value:new String[]{refresh,filter,apkStatus})if(!value.isEmpty())lines.add(value);
            if(checked>0)lines.add("Dernière vérification publicitaire réussie : "+DateFormat.getDateTimeInstance().format(new Date(checked)));
            lines.add(getString(R.string.auto_updates));
            if(!error.isEmpty())lines.add(getString(R.string.vpn_error,error));
            setIfChanged(details,android.text.TextUtils.join("\n",lines));
            lastAdsCheck=checked;lastRefreshStatus=refresh;lastFilterStatus=filter;lastApkStatus=apkStatus;lastError=error;
        }
        }
        int visibility=Updates.apk(this).exists()?View.VISIBLE:View.GONE;if(install.getVisibility()!=visibility)install.setVisibility(visibility);
        if(settingsInstall!=null&&settingsInstall.getVisibility()!=visibility)settingsInstall.setVisibility(visibility);
        updateInstallControls();
    }
    private void diagnostic(){
        if(!resumed||!diagnosticButton.isEnabled())return;
        if(selectedTab!=MainTab.ACTIVITY)return;
        final long request=++diagnosticRequest;
        NetworkDiagnostics stats=DnsVpn.diagnostics;
        boolean hasTunnel=stats.hasTunnel();boolean currentTunnel=DnsVpn.active;
        NetworkDiagnostics.Snapshot snap=hasTunnel?stats.snapshot():null;
        TcpHealth.State tcp=DnsVpn.tcpHealth.state();diagnosticButton.setEnabled(false);
        setIfChanged(diagnosticButton,R.string.ui_diagnostic_loading);
        try{new Thread(()->{long measured;try{android.os.Debug.MemoryInfo memory=new android.os.Debug.MemoryInfo();android.os.Debug.getMemoryInfo(memory);measured=Long.parseLong(memory.getMemoryStat("summary.total-pss"));}catch(RuntimeException e){measured=-1;}
            final long pss=measured;runOnUiThread(()->{
                if(isFinishing()||isDestroyed())return;
                diagnosticButton.setEnabled(true);setIfChanged(diagnosticButton,R.string.ui_diagnostic);
                if(resumed&&request==diagnosticRequest&&selectedTab==MainTab.ACTIVITY)showDiagnostic(snap,pss,tcp,currentTunnel);
            });},"bp-diagnostic").start();}catch(RuntimeException e){
            diagnosticButton.setEnabled(true);setIfChanged(diagnosticButton,R.string.ui_diagnostic);
            Toast.makeText(this,R.string.ui_diagnostic_failed,Toast.LENGTH_LONG).show();
        }
    }
    private void showDiagnostic(NetworkDiagnostics.Snapshot snap,long pss,TcpHealth.State tcp,boolean currentTunnel){
        int scope=snap==null?R.string.ui_no_tunnel:currentTunnel?R.string.ui_current_tunnel:R.string.ui_last_tunnel;
        String summary=getString(scope)+"\n"+(snap==null?getString(R.string.ui_diagnostic_no_data):
            getString(R.string.ui_diagnostic_summary,snap.completed(),snap.blocked(),snap.failed()));
        StringBuilder b=new StringBuilder(getString(R.string.brand_version,BuildConfig.VERSION_NAME)).append("\n").append(summary).append("\n");
        StringBuilder technical=new StringBuilder();
        if(snap!=null){
            String[] names={"UDP IPv4","UDP IPv6","TCP IPv4","TCP IPv6"};
            technical.append("État TCP : ").append(tcp).append("\n");
            for(int i=0;i<4;i++){
                long[] r=snap.rows[i];technical.append("\n").append(names[i]).append(": ");
                technical.append("\nTraitements terminés : ").append(r[0]).append(" | Bloquées : ").append(r[1])
                    .append(" | Échecs de résolution : ").append(r[2]).append("\nLatence de traitement moyenne / max (ms) : ")
                    .append(r[0]==0?"—":Long.toString(snap.mean(i))).append(" / ").append(r[0]==0?"—":Long.toString(r[4]))
                    .append("\nRejets / expiration file : ").append(r[5]).append(" | Événements perdus : ").append(r[6]).append("\n");
            }
            technical.append("\nSessions DNS TCP actives IPv4 / IPv6 : ").append(snap.sessions[0]).append(" / ").append(snap.sessions[1]);
            technical.append("\nPaquets non pris en charge / invalides : ").append(snap.invalidPackets).append("\n").append(snap.details()).append("\n");
        }
        technical.append("PSS processus (Kio, summary.total-pss) : ").append(pss<0?"indisponible":Long.toString(pss));
        String notice=getString(R.string.ui_diagnostic_privacy);
        String report=b.append("\n").append(technical).append("\n\n").append(notice).toString();
        LinearLayout body=new LinearLayout(this);body.setOrientation(LinearLayout.VERTICAL);body.setPadding(dp(20),dp(8),dp(20),dp(8));
        body.addView(BrandUi.text(this,summary,16,Gravity.START));
        protectionHelp(body,R.string.ui_diagnostic_privacy);
        BrandUi.Section detail=new BrandUi.Section(body,R.string.ui_diagnostic_details,0);
        TextView measurements=BrandUi.text(this,technical.toString(),14,Gravity.START);
        measurements.setTextIsSelectable(true);measurements.setSaveEnabled(false);detail.body.addView(measurements);
        ScrollView scroll=new ScrollView(this);scroll.addView(body);
        new AlertDialog.Builder(this).setTitle(R.string.brand_diagnostic_title).setView(scroll).setPositiveButton("Fermer",null)
            .setNeutralButton(R.string.ui_diagnostic_copy,(d,w)->{PrivacyUi.copySensitive(this,getString(R.string.brand_diagnostic_clip),report);}).show();
    }
    /** Advanced only; private draft is never saved in a Bundle or submitted without confirmation. */
    private void openSecurityExceptions(){
        if(!resumed||selectedTab!=MainTab.PROTECTION||isFinishing()||isDestroyed()||securityExceptionDialog!=null||SECURITY_EXCEPTION_BUSY.get())return;
        String original=Rules.securityExceptionsRequested(this);
        EditText input=new EditText(this);
        input.setInputType(android.text.InputType.TYPE_CLASS_TEXT|android.text.InputType.TYPE_TEXT_FLAG_MULTI_LINE|android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);PrivacyUi.privateInput(input);
        input.setMaxLines(6);input.setHint(R.string.ui_domain_hint);
        // Reject an oversized edit instead of silently truncating a domain or suffix.
        input.setFilters(new android.text.InputFilter[]{(src,start,end,dest,dstart,dend)->{
            if(ExceptionInput.acceptsEdit(dest.length(),dend-dstart,end-start))return null;
            input.setError(getString(R.string.ui_domain_limit));return dest.subSequence(dstart,dend);
        }});
        input.setText(original.length()<=ExceptionInput.MAX_CHARS?original:"");
        LinearLayout body=new LinearLayout(this);body.setOrientation(LinearLayout.VERTICAL);body.setPadding(dp(20),dp(8),dp(20),dp(8));
        protectionHelp(body,R.string.ui_security_exceptions_warning);
        if(ExceptionInput.validate(original)!=ExceptionInput.Result.OK)protectionHelp(body,R.string.ui_security_exceptions_invalid_saved);
        body.addView(input);
        ScrollView scroll=new ScrollView(this);scroll.addView(body);
        AlertDialog editor=new AlertDialog.Builder(this).setTitle(R.string.ui_security_exceptions).setView(scroll)
                .setNegativeButton(android.R.string.cancel,null).setPositiveButton(R.string.ui_domain_apply,null).create();
        trackSecurityExceptionDialog(editor);editor.show();
        editor.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            String raw=input.getText().toString();
            ExceptionInput.Result validation=ExceptionInput.validate(raw);
            if(validation!=ExceptionInput.Result.OK){input.setError(getString(validation==ExceptionInput.Result.TOO_LARGE?R.string.ui_domain_limit:R.string.ui_domain_invalid));return;}
            if(raw.equals(original)&&!Rules.securityExceptionsPending()&&!Rules.securityExceptionsWriteFailed()){editor.dismiss();return;}
            editor.dismiss();
            AlertDialog confirmation=new AlertDialog.Builder(this).setTitle(R.string.ui_security_exceptions_confirm_title)
                    .setMessage(R.string.ui_security_exceptions_warning).setNegativeButton(android.R.string.cancel,null)
                    .setPositiveButton(R.string.ui_security_exceptions_confirm,(d,w)->submitSecurityExceptions(original,raw)).create();
            trackSecurityExceptionDialog(confirmation);confirmation.show();
        });
    }
    private void trackSecurityExceptionDialog(AlertDialog dialog){
        securityExceptionDialog=dialog;dialog.setOnDismissListener(d->{if(securityExceptionDialog==dialog)securityExceptionDialog=null;});
    }
    private void submitSecurityExceptions(String original,String raw){
        if(!resumed||selectedTab!=MainTab.PROTECTION||isFinishing()||isDestroyed())return;
        if(!SECURITY_EXCEPTION_BUSY.compareAndSet(false,true))return;
        Context app=getApplicationContext();refreshSoon();
        try{new Thread(()->{
            boolean success=false;try{Rules.setSecurityExceptions(app,original,raw);success=true;}catch(Exception ignored){}finally{SECURITY_EXCEPTION_BUSY.set(false);}
            final boolean saved=success;
            runOnUiThread(()->{if(resumed&&selectedTab==MainTab.PROTECTION&&!isFinishing()&&!isDestroyed()){
                Toast.makeText(this,saved?R.string.ui_security_exceptions_saved:R.string.ui_security_exceptions_failed,Toast.LENGTH_LONG).show();refreshSoon();
            }});
        },"bp-security-exceptions").start();}catch(RuntimeException failure){SECURITY_EXCEPTION_BUSY.set(false);Toast.makeText(this,R.string.ui_security_exceptions_failed,Toast.LENGTH_LONG).show();refreshSoon();}
    }
    private void exceptions(){openExceptions(null);}
    private void openExceptions(ExceptionInput.EditorState restore){
        if(exceptionEditor!=null||!resumed||selectedTab!=MainTab.SETTINGS||isFinishing()||isDestroyed())return;
        String saved=getSharedPreferences("bp",0).getString("exceptions","");
        // Historical oversized values must remain editable without allocating a large list.
        if(restore!=null?restore.legacy:!ExceptionInput.Draft.listEligible(saved)){legacyExceptions(restore);return;}
        ExceptionInput.Draft draft=new ExceptionInput.Draft(restore==null?saved:restore.raw);
        Object revision=Rules.currentExceptionEdit();
        LinearLayout body=new LinearLayout(this);body.setOrientation(LinearLayout.VERTICAL);body.setPadding(dp(16),dp(8),dp(16),dp(8));
        TextView help=BrandUi.text(this,getString(R.string.ui_protection_domains_help)+"\n"+getString(R.string.ui_domain_list_help),16,Gravity.START);body.addView(help);
        TextView label=BrandUi.text(this,getString(R.string.ui_domain_single_label),16,Gravity.START);body.addView(label);
        EditText input=new EditText(this);input.setId(View.generateViewId());label.setLabelFor(input.getId());input.setMinHeight(dp(48));input.setSingleLine(true);
        input.setInputType(android.text.InputType.TYPE_CLASS_TEXT|android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        PrivacyUi.privateInput(input);input.setHint(R.string.ui_domain_single_hint);
        input.setFilters(new android.text.InputFilter[]{(source,start,end,dest,dstart,dend)->{
            if((long)dest.length()-(dend-dstart)+(end-start)<=254)return null;
            input.setError(getString(R.string.ui_domain_invalid));return dest.subSequence(dstart,dend);
        }});body.addView(input);
        TextView searchLabel=BrandUi.text(this,getString(R.string.ui_domain_search_label),16,Gravity.START);
        EditText search=new EditText(this);search.setId(View.generateViewId());searchLabel.setLabelFor(search.getId());search.setMinHeight(dp(48));search.setSingleLine(true);
        search.setInputType(android.text.InputType.TYPE_CLASS_TEXT|android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        PrivacyUi.privateInput(search);search.setFilters(new android.text.InputFilter[]{new android.text.InputFilter.LengthFilter(254)});
        TextView empty=BrandUi.text(this,getString(R.string.ui_domain_empty),16,Gravity.START);
        ListView list=new ListView(this);list.setNestedScrollingEnabled(true);list.setSaveEnabled(false);list.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);list.setEmptyView(empty);
        java.util.ArrayList<Integer> visibleIndices=new java.util.ArrayList<>();
        ArrayAdapter<String> adapter=new ArrayAdapter<String>(this,android.R.layout.simple_list_item_1,new java.util.ArrayList<String>()){
            @Override public View getView(int position,View convertView,android.view.ViewGroup parent){
                TextView row=(TextView)super.getView(position,convertView,parent);row.setMinHeight(dp(48));row.setSingleLine(false);row.setTextColor(getColor(R.color.pepouze_onsurface));
                row.setContentDescription(getString(R.string.ui_domain_remove_named,getItem(position)));return row;
            }
        };
        list.setAdapter(adapter);
        Runnable refreshList=()->{
            visibleIndices.clear();visibleIndices.addAll(draft.matchingIndices(search.getText().toString()));
            adapter.setNotifyOnChange(false);adapter.clear();
            for(int index:visibleIndices)adapter.add(draft.entries.get(index));
            empty.setText(draft.entries.isEmpty()?R.string.ui_domain_empty:R.string.ui_domain_search_empty);
            adapter.notifyDataSetChanged();
        };
        search.addTextChangedListener(new android.text.TextWatcher(){
            public void beforeTextChanged(CharSequence s,int start,int count,int after){}
            public void onTextChanged(CharSequence s,int start,int before,int count){refreshList.run();}
            public void afterTextChanged(android.text.Editable s){}
        });
        if(restore!=null){input.setText(restore.input);search.setText(restore.search);}
        refreshList.run();
        button(body,getString(R.string.ui_domain_add),()->{
            ExceptionInput.Draft.Add result=draft.add(input.getText().toString());
            if(result!=ExceptionInput.Draft.Add.OK){input.setError(getString(result==ExceptionInput.Draft.Add.DUPLICATE?R.string.ui_domain_duplicate:result==ExceptionInput.Draft.Add.TOO_LARGE?R.string.ui_domain_limit:R.string.ui_domain_invalid));input.requestFocus();return;}
            input.setText("");input.setError(null);search.setText("");refreshList.run();
        });
        body.addView(searchLabel);body.addView(search);body.addView(empty);
        body.addView(list,new LinearLayout.LayoutParams(-1,dp(200)));
        list.setOnItemClickListener((parent,row,position,id)->{
            int draftIndex=visibleIndices.get(position);String domain=draft.entries.get(draftIndex);
            showExceptionConfirmation(new AlertDialog.Builder(this).setTitle(R.string.ui_domain_remove_title).setMessage(getString(R.string.ui_domain_remove_detail,domain))
                .setNegativeButton(android.R.string.cancel,null).setPositiveButton(R.string.ui_domain_remove,(d,w)->{if(exceptionEditor!=null&&exceptionEditor.isShowing()&&!isFinishing()&&!isDestroyed()&&draftIndex<draft.entries.size()&&domain.equals(draft.entries.get(draftIndex))){draft.remove(draftIndex);refreshList.run();}}));
        });
        ScrollView scroll=new ScrollView(this);scroll.addView(body);
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle(R.string.ui_domains).setView(scroll).setNegativeButton(android.R.string.cancel,null).setPositiveButton(R.string.ui_domain_apply,null).create();
        dialog.show();trackExceptionEditor(dialog,()->new ExceptionInput.EditorState(saved,revision,draft.raw(),input.getText().toString(),search.getText().toString(),false));guardExceptionDismiss(dialog,()->!draft.raw().equals(saved)||input.getText().length()!=0);dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            if(input.getText().length()!=0){input.setError(getString(R.string.ui_domain_finish_input));input.requestFocus();return;}
            String raw=draft.raw();ExceptionInput.Result validation=ExceptionInput.validate(raw);
            if(validation!=ExceptionInput.Result.OK){input.setError(getString(validation==ExceptionInput.Result.TOO_LARGE?R.string.ui_domain_limit:R.string.ui_domain_invalid));input.requestFocus();return;}
            if(!Rules.isCurrentExceptionEdit(revision)){Toast.makeText(this,R.string.ui_domain_restore_conflict,Toast.LENGTH_LONG).show();dialog.dismiss();return;}
            if(!raw.equals(saved)||Rules.exceptionsPending())applyExceptions(dialog,raw);else dialog.dismiss();
        });
    }
    private void legacyExceptions(ExceptionInput.EditorState restore){
        LinearLayout fields=new LinearLayout(this);fields.setOrientation(LinearLayout.VERTICAL);fields.setPadding(dp(24),dp(8),dp(24),dp(8));
        TextView label=new TextView(this);label.setText(R.string.ui_domain_help);label.setTextSize(16);fields.addView(label);
        EditText e=new EditText(this);e.setId(View.generateViewId());label.setLabelFor(e.getId());e.setTextSize(16);e.setMinHeight(dp(48));e.setMinimumHeight(dp(48));
        e.setInputType(android.text.InputType.TYPE_CLASS_TEXT|android.text.InputType.TYPE_TEXT_FLAG_MULTI_LINE|android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        e.setMaxLines(6);PrivacyUi.privateInput(e);e.setHint(R.string.ui_domain_hint);String saved=getSharedPreferences("bp",0).getString("exceptions","");e.setText(restore==null?saved:restore.raw);fields.addView(e);
        Object revision=Rules.currentExceptionEdit();
        // Reject an oversized edit instead of silently truncating a pasted domain.
        e.setFilters(new android.text.InputFilter[]{(source,start,end,dest,dstart,dend)->{
            if(ExceptionInput.acceptsEdit(dest.length(),dend-dstart,end-start))return null;
            e.setError(getString(R.string.ui_domain_limit));return dest.subSequence(dstart,dend);
        }});
        TextView scope=BrandUi.text(this,getString(R.string.ui_protection_domains_help),16,Gravity.START);fields.addView(scope,0);
        ScrollView scroll=new ScrollView(this);scroll.addView(fields);
        AlertDialog dialog=new AlertDialog.Builder(this).setTitle(R.string.ui_domains).setView(scroll).setNegativeButton("Annuler",null).setPositiveButton("Enregistrer",null).create();
        dialog.show();
        trackExceptionEditor(dialog,()->new ExceptionInput.EditorState(saved,revision,e.getText().toString(),"","",true));
        guardExceptionDismiss(dialog,()->!saved.equals(e.getText().toString()));
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v->{
            String raw=e.getText().toString();
            ExceptionInput.Result validation=ExceptionInput.validate(raw);
            if(validation!=ExceptionInput.Result.OK){e.setError(getString(validation==ExceptionInput.Result.TOO_LARGE?R.string.ui_domain_limit:R.string.ui_domain_invalid));e.requestFocus();return;}
            if(!Rules.isCurrentExceptionEdit(revision)){Toast.makeText(this,R.string.ui_domain_restore_conflict,Toast.LENGTH_LONG).show();dialog.dismiss();return;}
            applyExceptions(dialog,raw);
        });
    }
    /** Explicit discard only; never save private draft data in a Bundle. */
    private void guardExceptionDismiss(AlertDialog dialog,java.util.function.BooleanSupplier dirty){
        dialog.setCanceledOnTouchOutside(false);
        dialog.setCancelable(false);
        Runnable close=()->{
            if(!dialog.isShowing()||isFinishing()||isDestroyed())return;
            if(!dirty.getAsBoolean()){dialog.dismiss();return;}
            showExceptionConfirmation(new AlertDialog.Builder(this).setTitle(R.string.ui_domain_discard_title)
                .setMessage(R.string.ui_domain_discard_detail)
                .setNegativeButton(R.string.ui_domain_keep_editing,null)
                .setPositiveButton(R.string.ui_domain_discard,(d,w)->dialog.dismiss()));
        };
        dialog.getButton(AlertDialog.BUTTON_NEGATIVE).setOnClickListener(v->close.run());
        dialog.setOnKeyListener((d,key,event)->{
            if(key!=KeyEvent.KEYCODE_BACK)return false;
            if(event.getAction()==KeyEvent.ACTION_UP&&!event.isCanceled())close.run();
            return true;
        });
    }
    private void applyExceptions(AlertDialog dialog,String raw){
            Context app=getApplicationContext();Object edit=Rules.saveExceptions(app,raw);dialog.dismiss();refreshSoon();
            try{new Thread(()->{boolean success;try{Rules.load(app);success=true;}catch(Exception ignored){success=false;}
                final boolean applied=success;runOnUiThread(()->{if(resumed&&!isFinishing()&&!isDestroyed()&&Rules.isCurrentExceptionEdit(edit))Toast.makeText(this,applied&&!Rules.exceptionsPending()?R.string.ui_exceptions_saved:R.string.ui_exceptions_pending,Toast.LENGTH_LONG).show();});},"bp-exceptions").start();}catch(RuntimeException e){
                // The saved revision remains pending; never claim it was applied.
                Toast.makeText(this,R.string.ui_exceptions_pending,Toast.LENGTH_LONG).show();
            }
    }
    private static final java.util.concurrent.atomic.AtomicBoolean APP_EXCLUSION_BUSY=new java.util.concurrent.atomic.AtomicBoolean();
    private void appExceptions(){
        if(APP_EXCLUSION_BUSY.get())return;
        if(!appsButton.isEnabled())return;
        if(!resumed||selectedTab!=MainTab.PROTECTION)return;
        appsButton.setEnabled(false);appsButton.setText(R.string.ui_apps_loading);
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
                    if(!pkg.equals(app.getPackageName())&&!byPackage.containsKey(pkg))byPackage.put(pkg,a.loadLabel(pm).toString());
                }
                java.util.Set<String> chosen=AppExclusions.current(app);
                result=AppExclusionList.build(byPackage,chosen,app.getPackageName(),app.getString(R.string.ui_apps_not_visible));
            }catch(RuntimeException ignored){}
            final AppExclusionList choices=result;
            runOnUiThread(()->{
                if(isFinishing()||isDestroyed())return;
                appsButton.setEnabled(true);appsButton.setText(R.string.ui_apps);
                if(!resumed)return;
                if(request!=appsRequest||selectedTab!=MainTab.PROTECTION)return;
                if(choices==null){Toast.makeText(this,R.string.ui_apps_failed,Toast.LENGTH_LONG).show();return;}
                showAppExceptions(choices);
            });
        },"bp-app-exceptions").start();}catch(RuntimeException e){
            appsButton.setEnabled(true);appsButton.setText(R.string.ui_apps);
            Toast.makeText(this,R.string.ui_apps_failed,Toast.LENGTH_LONG).show();
        }
    }
    private void showAppExceptions(AppExclusionList choices){
        String[] labels=choices.labels,pkgs=choices.packages;
        java.util.Set<String> chosen=choices.selected;
        java.util.Set<String> previous=new java.util.HashSet<>(chosen);
        boolean[] checked=new boolean[pkgs.length];for(int i=0;i<pkgs.length;i++)checked[i]=chosen.contains(pkgs[i]);
        new AlertDialog.Builder(this).setTitle(getString(R.string.ui_apps)).setMultiChoiceItems(labels,checked,(d,i,on)->{if(on)chosen.add(pkgs[i]);else chosen.remove(pkgs[i]);})
            .setNegativeButton(android.R.string.cancel,null).setPositiveButton("Appliquer",(d,w)->{
                java.util.Set<String> snapshot=new java.util.HashSet<>(chosen);
                if(!previous.containsAll(snapshot)){
                    new AlertDialog.Builder(this).setTitle(R.string.ui_apps_confirm_title)
                        .setMessage(R.string.ui_protection_apps_help).setNegativeButton(android.R.string.cancel,null)
                        .setPositiveButton(R.string.ui_apps_confirm_action,(dialog,which)->saveAppExceptions(previous,snapshot)).show();
                }else saveAppExceptions(previous,snapshot);
            }).show();
    }
    private void saveAppExceptions(java.util.Set<String> expected,java.util.Set<String> chosen){
        if(!resumed||selectedTab!=MainTab.PROTECTION||isFinishing()||isDestroyed())return;
        if(!APP_EXCLUSION_BUSY.compareAndSet(false,true))return;
        Context app=getApplicationContext();
        appsButton.setEnabled(false);
        try{new Thread(()->{
            boolean saved=false;
            try{
                saved=AppExclusions.save(app,expected,chosen);
            }catch(RuntimeException ignored){}
            final boolean persisted=saved;
            runOnUiThread(()->{
                APP_EXCLUSION_BUSY.set(false);
                boolean reloadFailed=false;
                if(persisted&&(DnsVpn.active||DnsVpn.recovering))try{
                    app.startForegroundService(new Intent(app,DnsVpn.class).setAction(DnsVpn.RELOAD));
                }catch(RuntimeException e){reloadFailed=true;}
                if(isFinishing()||isDestroyed())return;
                appsButton.setEnabled(true);
                if(!persisted)Toast.makeText(this,R.string.ui_apps_write_failed,Toast.LENGTH_LONG).show();
                else if(reloadFailed)Toast.makeText(this,R.string.ui_apps_reload_failed,Toast.LENGTH_LONG).show();
                refreshSoon();
            });
        },"bp-app-exclusion-save").start();}catch(RuntimeException e){
            APP_EXCLUSION_BUSY.set(false);appsButton.setEnabled(true);
            Toast.makeText(this,R.string.ui_apps_write_failed,Toast.LENGTH_LONG).show();
        }
    }
    private void updateInstallControls(){
        updateInstallControl(install);updateInstallControl(settingsInstall);
    }
    private void updateInstallControl(Button b){
        if(b==null)return;
        if(b.isEnabled()==checkingInstall)b.setEnabled(!checkingInstall);
        setIfChanged(b,checkingInstall?R.string.ui_install_checking:R.string.ui_install);
    }
    private void installUpdate(){
        if(checkingInstall)return;
        if(!resumed||(selectedTab!=MainTab.HOME&&selectedTab!=MainTab.SETTINGS))return;
        checkingInstall=true;updateInstallControls();
        final long request=++installRequest;
        Context app=getApplicationContext();
        try{new Thread(()->{
            Uri verified=null;boolean failed=false;
            // An unexpected platform error must not strand the two install buttons.
            // Fail closed; do not hand an unverified APK to Android.
            try{verified=Updates.verifiedUri(app);}catch(RuntimeException e){failed=true;}
            final Uri candidate=verified;final boolean ok=candidate!=null,checkFailed=failed;
            runOnUiThread(()->{
                checkingInstall=false;
                if(isFinishing()||isDestroyed())return;
                updateInstallControls();
                if(!resumed)return;
                if(request!=installRequest)return;
                if(selectedTab!=MainTab.HOME&&selectedTab!=MainTab.SETTINGS)return;
                if(checkFailed){Toast.makeText(this,R.string.ui_update_check_failed,Toast.LENGTH_LONG).show();return;}
                if(!ok){Toast.makeText(this,getString(R.string.ui_update_invalid),Toast.LENGTH_LONG).show();return;}
                try{
                    if(!getPackageManager().canRequestPackageInstalls()){
                        new AlertDialog.Builder(this).setTitle(R.string.ui_install_permission_title)
                            .setMessage(R.string.ui_install_authorize).setNegativeButton("Annuler",null)
                            .setPositiveButton(R.string.ui_install_open_settings,(d,w)->{
                                if(!resumed||isFinishing()||isDestroyed()||request!=installRequest||(selectedTab!=MainTab.HOME&&selectedTab!=MainTab.SETTINGS))return;
                                try{startActivity(new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,Uri.parse("package:"+getPackageName())));}
                                catch(android.content.ActivityNotFoundException|SecurityException e){Toast.makeText(this,R.string.ui_install_settings_failed,Toast.LENGTH_LONG).show();}
                            }).show();
                        return;
                    }
                    new AlertDialog.Builder(this).setTitle(R.string.ui_install_confirm_title).setMessage(R.string.ui_install_confirm_detail)
                        .setNegativeButton(android.R.string.cancel,null).setPositiveButton(R.string.ui_install_confirm_action,(d,w)->{
                            if(!resumed||isFinishing()||isDestroyed()||request!=installRequest||(selectedTab!=MainTab.HOME&&selectedTab!=MainTab.SETTINGS))return;
                            try{startActivity(new Intent(Intent.ACTION_VIEW).setDataAndType(candidate,"application/vnd.android.package-archive").addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION));}
                            catch(RuntimeException e){Toast.makeText(this,R.string.ui_update_install_failed,Toast.LENGTH_LONG).show();}
                        }).show();
                }catch(RuntimeException e){Toast.makeText(this,getString(R.string.ui_update_install_failed),Toast.LENGTH_LONG).show();}
            });
        },"bp-install-check").start();}catch(RuntimeException e){
            checkingInstall=false;updateInstallControls();
            Toast.makeText(this,R.string.ui_update_check_failed,Toast.LENGTH_LONG).show();
        }
    }
}
