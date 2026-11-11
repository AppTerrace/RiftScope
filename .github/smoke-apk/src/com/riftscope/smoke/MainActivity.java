package com.riftscope.smoke;

import android.app.Activity;
import android.os.Bundle;
import android.webkit.WebView;

/**
 * The one class of the app CI decompiles. It holds what the decompile stage
 * looks for in an app's own code: a WebView with JavaScript on, and a URL.
 */
public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        WebView view = new WebView(this);
        view.getSettings().setJavaScriptEnabled(true);
        view.loadUrl("https://api.smoke.riftscope.test/v1/status");
        setContentView(view);
    }
}
