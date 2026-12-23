package in.paisabank.app;

import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.URL;

class Legacy {
    int login() throws IOException {
        HttpURLConnection c = (HttpURLConnection) new URL(App.BASE + "/v1/auth/login").openConnection();
        c.setRequestMethod("POST");
        return c.getResponseCode();
    }

    int account(String id) throws IOException {
        return ((HttpURLConnection) new URL(App.BASE + "/v1/accounts/" + id).openConnection()).getResponseCode();
    }

    int customer(String id) throws IOException {
        return ((HttpURLConnection) new URL(String.format("%s/v1/customers/%s", App.BASE, id)).openConnection()).getResponseCode();
    }

    // fake values, the leak test looks for them
    int rates() throws IOException {
        return ((HttpURLConnection) new URL("https://demo:FAKE-PASS-7731@api.paisabank.local/v2/rates?key=FAKE-KEY-90417&phone=9812345670").openConnection()).getResponseCode();
    }

    int fromServer(String[] parts) throws IOException {
        return ((HttpURLConnection) new URL(App.BASE + "/v2/" + String.join("/", parts)).openConnection()).getResponseCode();
    }
}
