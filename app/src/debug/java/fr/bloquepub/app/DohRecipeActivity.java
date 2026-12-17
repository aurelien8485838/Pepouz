package fr.bloquepub.app;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;

/** Debug-only entry point: no caller-supplied domains, no production component. */
public final class DohRecipeActivity extends Activity {
    @Override public void onCreate(Bundle state){
        super.onCreate(state);
        TextView status=new TextView(this);
        status.setText("DNS qualification in progress");
        setContentView(status);
        final boolean official=getIntent().getBooleanExtra("official_ads_renewal",false);
        final boolean fresh=getIntent().getBooleanExtra("official_ads_fresh",false);
        if(official&&fresh){finish();return;}
        final String reportName=fresh?"official-ads-fresh":official?"official-ads-renewal":"doh-recipe";
        new Thread(()->{
            String report;
            try{report=fresh?OfficialAdsRecipe.fresh(this):official?OfficialAdsRecipe.run(this):DohRecipe.run(this);}
            catch(Exception e){report="RECIPE_ERROR "+e.getClass().getSimpleName()+"\n";}
            try{
                File temp=new File(getFilesDir(),reportName+".tmp");
                Files.write(temp.toPath(),report.getBytes(StandardCharsets.UTF_8));
                Files.move(temp.toPath(),new File(getFilesDir(),reportName+".txt").toPath(),StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING);
            }catch(Exception e){android.util.Log.e("PepouzRecipe","Report write failed",e);}
            final String result=report;
            runOnUiThread(()->status.setText(result));
        },"pepouz-debug-recipe").start();
    }
}
