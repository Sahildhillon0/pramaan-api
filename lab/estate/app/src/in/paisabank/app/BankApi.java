package in.paisabank.app;

import java.util.Map;
import okhttp3.ResponseBody;
import retrofit2.Call;
import retrofit2.http.*;

interface BankApi {
    @POST("v2/auth/login") Call<ResponseBody> login(@Body Map<String, String> body);
    @POST("v2/auth/otp/send") Call<ResponseBody> sendOtp(@Body Map<String, String> body);
    @POST("v2/auth/otp/verify") Call<ResponseBody> verifyOtp(@Body Map<String, String> body);
    @POST("v2/devices/register") Call<ResponseBody> register(@Body Map<String, String> body);
    @GET("v2/me/accounts") Call<ResponseBody> accounts();
    @GET("v2/accounts/{id}") Call<ResponseBody> account(@Path("id") String id);
    @GET("v2/accounts/{id}/transactions") Call<ResponseBody> transactions(@Path("id") String id, @Query("page") int page);
    @GET("v2/accounts/{id}/export") Call<ResponseBody> export(@Path("id") String id);
    @GET("v2/products") Call<ResponseBody> products();
    @POST("v2/cart/checkout") Call<ResponseBody> checkout(@Body Map<String, String> body);
    @POST("v2/orders/{order}/pay") Call<ResponseBody> pay(@Path("order") String order);
    @HTTP(method = "POST", path = "v2/orders/{order}/confirm", hasBody = true) Call<ResponseBody> confirm(@Path("order") String order, @Body Map<String, String> body);
    @GET("v2/cards") Call<ResponseBody> cards();
    @GET("v2/cards/{card}/limits") Call<ResponseBody> limits(@Path("card") String card);
    @POST("v2/cards/{card}/block") Call<ResponseBody> block(@Path("card") String card);
    @GET("v2/notifications") Call<ResponseBody> notifications();
    @POST("v2/notifications/{note}/read") Call<ResponseBody> read(@Path("note") String note);
    @GET Call<ResponseBody> next(@Url String anywhere);
}
