package com.textrefiner.gatewayservice.filter;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cloud.gateway.filter.GatewayFilter;
import org.springframework.cloud.gateway.filter.factory.AbstractGatewayFilterFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;

/**
 * 라우트에 적용하면 Authorization 헤더의 access 토큰을 검증하고,
 * 검증된 sub(이메일)를 X-User-Email 헤더로 하위 서비스에 전달한다.
 * (클라이언트가 보낸 X-User-Email 제거는 {@link StripUserEmailHeaderFilter}가 모든 요청에 대해 먼저 수행한다.)
 */
@Slf4j
@Component
public class JwtAuthenticationFilter extends AbstractGatewayFilterFactory<JwtAuthenticationFilter.Config> {

    public static final String USER_EMAIL_HEADER = "X-User-Email";

    // auth-service JwtProvider와 같은 이름/값이어야 한다
    private static final String TOKEN_TYPE_CLAIM = "tokenType";
    private static final String ACCESS = "access";
    private static final String BEARER_PREFIX = "Bearer ";

    private final SecretKey secretKey;

    // application.yml에서 시크릿 키를 불러와서 암호화 키로 변환 (auth-service와 동일하게 UTF-8 바이트 사용)
    public JwtAuthenticationFilter(@Value("${jwt.secret}") String secret) {
        super(Config.class);
        this.secretKey = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
    }

    public static class Config {
        // 필터에 필요한 설정값이 있다면 여기에 추가
    }

    @Override
    public GatewayFilter apply(Config config) {
        return (exchange, chain) -> {
            ServerHttpRequest request = exchange.getRequest();

            // 1. "Bearer <토큰>" 형식의 Authorization 헤더 확인
            String authorizationHeader = request.getHeaders().getFirst(HttpHeaders.AUTHORIZATION);
            if (authorizationHeader == null || !authorizationHeader.startsWith(BEARER_PREFIX)) {
                return onError(exchange, "인증 토큰이 필요합니다.");
            }
            String token = authorizationHeader.substring(BEARER_PREFIX.length()).trim();

            // 2. 서명/만료 검증
            Claims claims;
            try {
                claims = Jwts.parserBuilder()
                        .setSigningKey(secretKey)
                        .build()
                        .parseClaimsJws(token)
                        .getBody();
            } catch (Exception e) {
                log.warn("JWT 검증 실패: {}", e.getMessage());
                return onError(exchange, "유효하지 않은 토큰입니다.");
            }

            // 3. access 토큰만 허용 (refresh 토큰으로 일반 API 호출 차단)
            if (!ACCESS.equals(claims.get(TOKEN_TYPE_CLAIM, String.class))) {
                log.warn("access 토큰이 아닌 토큰으로 접근 시도");
                return onError(exchange, "유효하지 않은 토큰입니다.");
            }

            // 4. sub(이메일)가 없으면 사용자를 식별할 수 없으므로 거부
            String email = claims.getSubject();
            if (email == null || email.isBlank()) {
                return onError(exchange, "유효하지 않은 토큰입니다.");
            }

            // 5. 검증된 이메일을 헤더로 전달 (set으로 항상 덮어쓴다)
            ServerHttpRequest authenticated = request.mutate()
                    .headers(h -> h.set(USER_EMAIL_HEADER, email))
                    .build();
            return chain.filter(exchange.mutate().request(authenticated).build());
        };
    }

    // 다른 서비스의 에러 규격과 같은 {status, message} JSON으로 401 응답
    private Mono<Void> onError(ServerWebExchange exchange, String message) {
        ServerHttpResponse response = exchange.getResponse();
        response.setStatusCode(HttpStatus.UNAUTHORIZED);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        String body = "{\"status\":401,\"message\":\"" + message + "\"}";
        return response.writeWith(Mono.just(response.bufferFactory().wrap(body.getBytes(StandardCharsets.UTF_8))));
    }
}
