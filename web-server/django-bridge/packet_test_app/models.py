from django.db import models
from django.utils import timezone 

class UnauthThreatLog(models.Model):
    id = models.AutoField(primary_key=True)
    ip_address = models.CharField(max_length=45, verbose_name="Source IP")
    mac_address = models.CharField(max_length=17, verbose_name="Source MAC")
    threat_type = models.CharField(
        max_length=50, 
        verbose_name="Threat Type",
        help_text="e.g., DGA_NXDOMAIN, MAC_SPOOFING, UNAUTH_ACCESS"
    )
    target_info = models.CharField(
        max_length=255, 
        null=True, 
        blank=True,
        verbose_name="Target Domain/Payload"
    )
    detected_at = models.DateTimeField(default=timezone.now, verbose_name="Detected Time")
    action_taken = models.CharField(
        max_length=20, 
        default="BLOCKED", 
        verbose_name="Action Taken (e.g., BLOCKED, RST_SENT)"
    )

    class Meta:
        db_table = 'unauth_threat_log'
        ordering = ['-detected_at']

    def __str__(self):
        return f"[{self.threat_type}] {self.ip_address} ({self.mac_address}) -> {self.target_info}"

class BlacklistAddr(models.Model):
    blacklist_id = models.AutoField(primary_key=True, db_comment='현재 테이블 id')
    blacklist_domain = models.CharField(unique=True, max_length=255, db_comment='접근 금지(블랙 리스트) 사이트 도메인')
    deleted_at = models.DateField(blank=True, null=True, db_comment='접근 금지 사이트 임시 삭제 일자(5년 보관 후 자동 삭제)')
    source = models.CharField(max_length=50, default='USER', db_comment='출처 구분 (수동, ai, 의심)')
    ai_score = models.FloatField(default=-1.0, blank=True, null=True, db_comment='AI 판별 점수')

    class Meta:
        managed = False
        db_table = 'blacklist_addr'


class Employees(models.Model):
    employee_number = models.AutoField(primary_key=True)
    employee_id = models.CharField(unique=True, max_length=50)
    hire_date = models.DateField()
    deleted_at = models.DateField(blank=True, null=True)
    email = models.CharField(unique=True, max_length=255)
    address = models.CharField(max_length=255)
    phone_number = models.CharField(unique=True, max_length=11)
    jumin_no = models.CharField(unique=True, max_length=13)
    is_manager = models.IntegerField()
    status_code = models.ForeignKey(
        'EmployeeStatusCodes', 
        on_delete=models.DO_NOTHING, 
        db_column='status_code', 
        blank=True, 
        null=True
    )
    name = models.CharField(max_length=255)
    password = models.CharField(max_length=255)
    otp_secret = models.CharField(max_length=128, blank=True, null=True, db_comment='구글 OTP 2차 인증용 시크릿 키')

    class Meta:
        managed = False
        db_table = 'employees'

class EmployeeStatusCodes(models.Model):
    status_code = models.IntegerField(primary_key=True)
    status_name = models.CharField(max_length=50)
    display_name = models.CharField(max_length=50)
    description = models.CharField(max_length=255, blank=True, null=True)

    class Meta:
        managed = False
        db_table = 'employee_status_codes'


class OnlineIpMacMismatchLog(models.Model):
    online_ip_mac_mismatch_log_id = models.AutoField(primary_key=True, db_comment='현재 테이블 id')
    online_list_log = models.ForeignKey('OnlineListLog', models.DO_NOTHING, db_comment='online_list_log 테이블 참조')
    mismatch_mac_addr = models.CharField(max_length=17, db_comment='맞지 않은 MAC주소')
    insert_time = models.DateTimeField(default=timezone.now, db_comment='데이터가 추가된 시간(5년 보관 후 자동 삭제)')

    class Meta:
        managed = False
        db_table = 'online_ip_mac_mismatch_log'


class OnlineList(models.Model):
    employee = models.OneToOneField(Employees, models.DO_NOTHING, primary_key=True, db_comment='사원 번호, employees 테이블 참조')
    online_ip = models.IntegerField(db_comment='내부망에서 접속 중인 PC ip 뒷번호')
    login_time = models.DateTimeField(default=timezone.now, db_comment='접속한 시간')
    online_mac_addr = models.CharField(max_length=17, db_comment='내부망에서 접속 중인 PC 맥주소')

    class Meta:
        managed = False
        db_table = 'online_list'


class OnlineListLog(models.Model):
    online_list_log_id = models.AutoField(primary_key=True, db_comment='현재 테이블 id')
    employee = models.ForeignKey(Employees, models.DO_NOTHING, db_comment='사원 번호, employees 테이블 참조')
    online_ip = models.IntegerField(db_comment='내부망에서 접속 중인 PC ip 뒷번호')
    login_time = models.DateTimeField(default=timezone.now, db_comment='접속한 시간(5년 보관 후 자동 삭제)')
    online_mac_addr = models.CharField(max_length=17, db_comment='내부망에서 접속 중인 PC 맥주소')

    class Meta:
        managed = False
        db_table = 'online_list_log'


class ProspectiveMembers(models.Model):
    members_table_id = models.AutoField(primary_key=True, db_comment='테이블 id')
    member_id = models.CharField(unique=True, max_length=50, db_comment='가입 요청 아이디')
    password = models.CharField(max_length=255, db_comment='가입 요청 비밀번호')
    name = models.CharField(max_length=255, db_comment='가입 희망자 이름')
    date_of_request = models.DateField(db_comment='가입 요청 일자(한달 후 자동 삭제)')
    email = models.CharField(unique=True, max_length=255, db_comment='이메일')
    address = models.CharField(max_length=255, db_comment='실제 주소')
    phone_number = models.CharField(unique=True, max_length=11, db_comment='휴대 전화 번호')
    jumin_no = models.CharField(unique=True, max_length=13, db_comment='주민 번호')

    class Meta:
        managed = False
        db_table = 'prospective_members'


class WebAccessLog(models.Model):
    web_access_log_id = models.AutoField(primary_key=True, db_comment='통합 웹 접근 로그 id')
    online_list_log = models.ForeignKey(OnlineListLog, models.DO_NOTHING, db_comment='online_list_log 참조')
    target_url = models.CharField(max_length=255, db_comment='접근한 도메인/URL')
    access_flag = models.CharField(max_length=50, db_comment='접근 상태 분류 (예: 정상, 블랙리스트 등)')
    ai_score = models.FloatField(default=-1.0, null=True, blank=True, db_comment='AI 차단 시 위험도 점수 (해당 없으면 -1)')
    access_time = models.DateTimeField(default=timezone.now, db_comment='접근 시간(5년 보관 후 자동 삭제)')
    ai_status_code = models.IntegerField(default=0, db_comment='AI 상세 판정 코드')

    class Meta:
        managed = False
        db_table = 'web_access_log'


class WhitelistAddr(models.Model):
    whitelist_id = models.AutoField(primary_key=True, db_comment='현재 테이블 id')
    whitelist_domain = models.CharField(unique=True, max_length=255, db_comment='화이트 리스트 사이트 도메인')
    deleted_at = models.DateField(blank=True, null=True, db_comment='화이트 리스트 사이트 임시 삭제 일자(5년 보관 후 자동 삭제)')
    is_protected = models.BooleanField(default=False, db_comment='데이터 보호 처리')
    source = models.CharField(max_length=50, default='USER', db_comment='출처 구분 (수동, ai, 의심)')
    ai_score = models.FloatField(default=-1.0, blank=True, null=True, db_comment='AI 판별 점수')

    class Meta:
        managed = False
        db_table = 'whitelist_addr'


        
class AiModelMetrics(models.Model):
    AI_model_metrics_id = models.AutoField(primary_key=True, db_comment='현재 테이블 id')
    version_name = models.CharField(max_length=50, unique=True, db_comment='모델 버전(X축)')
    model_algorithm = models.CharField(max_length=100, db_comment='알고리즘 명')
    trained_at = models.DateTimeField(db_comment='훈련 일시')
    hyperparameters = models.TextField(db_comment='튜닝 설정값')
    tp_count = models.IntegerField(db_comment='실제 값: 성공 / 예측 값: 성공')
    tn_count = models.IntegerField(db_comment='실제 값: 실패 / 예측 값: 실패')
    fp_count = models.IntegerField(db_comment='실제 값: 실패 / 예측 값: 성공')
    fn_count = models.IntegerField(db_comment='실제 값: 성공 / 예측 값: 실패')
    accuracy = models.FloatField(db_comment='정확도(Y축)')
    precision = models.FloatField(db_comment='정정밀도(Y축)')
    f1_score = models.FloatField(db_comment='F1 스코어(Y축)')
    is_active = models.BooleanField(default=False, db_comment='실서버 가동 여부')

    class Meta:
        managed = False
        db_table = 'AI_model_metrics'

class AiThresholdConfig(models.Model):
    config_id = models.AutoField(primary_key=True, db_comment='설정 테이블 id')
    black_limit = models.IntegerField(default=70, db_comment='블랙리스트 확정 임계값')
    black_doubt_limit = models.IntegerField(default=51, db_comment='블랙리스트 의심 임계값')
    white_doubt_limit = models.IntegerField(default=31, db_comment='화이트리스트 의심 임계값')
    updated_at = models.DateTimeField(auto_now=True, db_comment='최근 설정 변경 시간')

    class Meta:
        managed = False  
        db_table = 'ai_threshold_config'
