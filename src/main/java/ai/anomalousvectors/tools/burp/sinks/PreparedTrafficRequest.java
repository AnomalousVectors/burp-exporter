package ai.anomalousvectors.tools.burp.sinks;

import java.util.Map;
import java.util.function.LongConsumer;

import burp.api.montoya.http.message.requests.HttpRequest;

/** Source-thread request snapshot shared by HTTP exchanges and WebSocket upgrades. */
record PreparedTrafficRequest(Map<String, Object> document, String url,
        RequestResponseDocBuilder.PreparedTrafficMessage message) {

    // All Montoya access finishes here; only owned representations reach preparation workers.
    static PreparedTrafficRequest capture(HttpRequest request, LongConsumer reserve, String logPrefix) {
        var service = request.httpService();
        var message = RequestResponseDocBuilder.prepareTrafficRequest(request, reserve);
        var document = message.document();
        String url = RequestResponseDocBuilder.buildBestEffortUrl(request, service, document, logPrefix);
        document.put("url", HttpMessageDocSupport.urlObject(url, service));
        document.put("protocol", TrafficProtocolFields.requestProtocol(
                RequestResponseDocBuilder.safeRequestHttpVersion(request, reserve)));
        return new PreparedTrafficRequest(document, url, message);
    }
}
