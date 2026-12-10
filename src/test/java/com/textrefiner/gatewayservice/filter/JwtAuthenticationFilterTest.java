package com.textrefiner.gatewayservice.filter;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.cloud.gateway.filter.GatewayFilter;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

/** gateway JWT 필터 단위 테스트. Spring 컨텍스트/Eureka 없이 실행된다. */
class JwtAuthenticationFilterTest {

    private static final String SECRET = "unit-test-secret-key-for-gateway-filter-0123456789";
    private static final SecretKey KEY = Keys.hmacShaKeyFor(SECRET.getBytes(StandardCharsets.UTF_8));

    private final JwtAuthenticationFilter factory = new JwtAuthenticationFilter(SECRET);
    private final StripUserEmailHeaderFilter stripFilter = new StripUserEmailHeaderFilter();

    private String token(String subject, String tokenType, long ttlMillis) {
        var builder = Jwts.builder()
                .setIssuedAt(new Date())
                .setExpiration(new Date(System.currentTimeMillis() + ttlMillis))
                .signWith(KEY, SignatureAlgorithm.HS256);
        if (subject != null) builder.setSubject(subject);
        if (tokenType != null) builder.claim("tokenType", tokenType);
        return builder.compact();
    }

    /** 필터를 실행하고, 다음 체인에 전달된 exchange를 반환한다(통과하지 못하면 null). */
    private ServerWebExchange run(MockServerWebExchange exchange) {
        AtomicReference<ServerWebExchange> passed = new AtomicReference<>();
        GatewayFilterChain chain = e -> {
            passed.set(e);
            return Mono.empty();
        };
        GatewayFilter filter = factory.apply(new JwtAuthenticationFilter.Config());
        filter.filter(exchange, chain).block();
        return passed.get();
    }

    private MockServerWebExchange exchange(String authorization, String spoofedEmail) {
        MockServerHttpRequest.BaseBuilder<?> req = MockServerHttpRequest.get("/api/v1/chats/rooms");
        if (authorization != null) req.header("Authorization", authorization);
        if (spoofedEmail != null) req.header("X-User-Email", spoofedEmail);
        return MockServerWebExchange.from(req);
    }

    @Test
    @DisplayName("유효한 access 토큰이면 통과하고 sub가 X-User-Email로 전달된다")
    void validAccessTokenPassesWithEmailHeader() {
        MockServerWebExchange ex = exchange("Bearer " + token("me@example.com", "access", 60_000), null);

        ServerWebExchange passed = run(ex);

        assertThat(passed).isNotNull();
        assertThat(passed.getRequest().getHeaders().getFirst("X-User-Email")).isEqualTo("me@example.com");
    }

    @Test
    @DisplayName("클라이언트가 보낸 X-User-Email은 검증된 sub로 덮어써진다")
    void spoofedHeaderIsOverwrittenWithVerifiedSubject() {
        MockServerWebExchange ex = exchange("Bearer " + token("me@example.com", "access", 60_000), "victim@example.com");

        ServerWebExchange passed = run(ex);

        assertThat(passed.getRequest().getHeaders().get("X-User-Email")).containsExactly("me@example.com");
    }

    @Test
    @DisplayName("전역 필터는 필터가 없는 라우트에서도 위조된 X-User-Email을 제거한다")
    void globalFilterStripsSpoofedHeader() {
        MockServerWebExchange ex = exchange(null, "victim@example.com");
        AtomicReference<ServerWebExchange> passed = new AtomicReference<>();

        stripFilter.filter(ex, e -> {
            passed.set(e);
            return Mono.empty();
        }).block();

        assertThat(passed.get().getRequest().getHeaders().containsHeader("X-User-Email")).isFalse();
    }

    @Test
    @DisplayName("refresh 토큰으로는 접근할 수 없다")
    void refreshTokenIsRejected() {
        MockServerWebExchange ex = exchange("Bearer " + token("me@example.com", "refresh", 60_000), null);

        assertThat(run(ex)).isNull();
        assertThat(ex.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    @DisplayName("tokenType claim이 없는 토큰은 거부된다")
    void tokenWithoutTypeIsRejected() {
        MockServerWebExchange ex = exchange("Bearer " + token("me@example.com", null, 60_000), null);

        assertThat(run(ex)).isNull();
        assertThat(ex.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    @DisplayName("sub가 없는 토큰은 거부된다")
    void tokenWithoutSubjectIsRejected() {
        MockServerWebExchange ex = exchange("Bearer " + token(null, "access", 60_000), null);

        assertThat(run(ex)).isNull();
        assertThat(ex.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    @DisplayName("만료된 토큰은 거부된다")
    void expiredTokenIsRejected() {
        MockServerWebExchange ex = exchange("Bearer " + token("me@example.com", "access", -1_000), null);

        assertThat(run(ex)).isNull();
        assertThat(ex.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    @DisplayName("다른 키로 서명된 토큰은 거부된다")
    void tokenSignedWithOtherKeyIsRejected() {
        SecretKey otherKey = Keys.hmacShaKeyFor("another-secret-key-another-secret-key-0000".getBytes(StandardCharsets.UTF_8));
        String forged = Jwts.builder().setSubject("me@example.com").claim("tokenType", "access")
                .setExpiration(new Date(System.currentTimeMillis() + 60_000))
                .signWith(otherKey, SignatureAlgorithm.HS256).compact();
        MockServerWebExchange ex = exchange("Bearer " + forged, null);

        assertThat(run(ex)).isNull();
        assertThat(ex.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
    }

    @Test
    @DisplayName("Authorization 헤더가 없거나 Bearer 형식이 아니면 거부된다")
    void missingOrMalformedAuthorizationIsRejected() {
        String valid = token("me@example.com", "access", 60_000);

        for (String header : new String[]{null, valid, "bearer " + valid, "Token " + valid}) {
            MockServerWebExchange ex = exchange(header, null);
            assertThat(run(ex)).as("헤더: %s", header).isNull();
            assertThat(ex.getResponse().getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        }
    }
}
