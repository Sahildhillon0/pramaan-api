package in.paisabank.app;

import java.io.IOException;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;

class Checkout {
    private final OkHttpClient http;

    Checkout(OkHttpClient http) { this.http = http; }

    int coupon(String order, String code) throws IOException {
        String body = "{\"orderId\":\"" + order + "\",\"code\":\"" + code + "\"}";
        Request r = new Request.Builder().url(App.BASE + "/internal/coupon/apply").post(RequestBody.create(body, MediaType.get("application/json"))).build();
        return http.newCall(r).execute().code();
    }

    int track(String event) throws IOException {
        Request r = new Request.Builder().url("https://collect.metrics.example/v3/events?event=" + event).build();
        return http.newCall(r).execute().code();
    }
}
