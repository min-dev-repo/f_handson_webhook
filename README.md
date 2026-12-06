• 외부 결제/이벤트 Webhook을 안전하게 수신하고 중복 처리를 막는 createWebhookHandler를 개선하세요.
• 서명 검증: rawBody(문자열/Buffer)와 timestamp를 조합해 HMAC-SHA256 서명을 검증합니다. 타이밍 공격 방지(crypto.timingSafeEqual)를 반드시 적용하세요.
• 리플레이 공격 방지: 요청 timestamp가 현재 시각과 toleranceSec(기본 300초) 이상 차이나면 거부합니다.
• 멱등성(Idempotency): 동일한 eventId가 중복 도착하면 핸들러(onEvent)를 다시 실행하지 않고 중복 응답을 반환합니다.
o 동시 요청(in-flight)이 들어와도 onEvent는 정확히 1번만 실행되어야 합니다.
o onEvent 실행 중 에러가 나면 멱등성 기록을 롤백해 재시도가 가능해야 합니다.
• 메모리 제한: 멱등성 저장소가 무한정 커지지 않도록 TTL 또는 최대 크기 제한을 두세요.
