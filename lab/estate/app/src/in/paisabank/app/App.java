package in.paisabank.app;

import java.io.IOException;
import java.util.Map;
import okhttp3.OkHttpClient;
import retrofit2.Retrofit;

public class App {
    static final String BASE = "https://api.paisabank.local";

    public static void main(String[] a) throws IOException {
        OkHttpClient http = new OkHttpClient();
        BankApi api = new Retrofit.Builder().baseUrl(BASE + "/").client(http).build().create(BankApi.class);
        api.login(Map.of("username", a[0])).execute();
        api.sendOtp(Map.of()).execute();
        api.verifyOtp(Map.of()).execute();
        api.register(Map.of()).execute();
        api.accounts().execute();
        api.account(a[1]).execute();
        api.transactions(a[1], 1).execute();
        api.export(a[1]).execute();
        api.products().execute();
        api.checkout(Map.of()).execute();
        api.pay(a[2]).execute();
        api.confirm(a[2], Map.of()).execute();
        api.cards().execute();
        api.limits(a[3]).execute();
        api.block(a[3]).execute();
        api.notifications().execute();
        api.read(a[4]).execute();
        api.next(a[5]).execute();
        Checkout c = new Checkout(http);
        System.out.println(c.coupon(a[2], a[6]) + c.track("open"));
        Legacy old = new Legacy();
        System.out.println(old.login() + old.account(a[1]) + old.customer(a[1]) + old.rates() + old.fromServer(a));
    }
}
