-- MySQL dump 10.19  Distrib 10.3.39-MariaDB, for Linux (x86_64)
--
-- Host: localhost    Database: internal_db
-- ------------------------------------------------------
-- Server version	10.3.39-MariaDB

/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;
/*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;
/*!40101 SET NAMES utf8mb4 */;
/*!40103 SET @OLD_TIME_ZONE=@@TIME_ZONE */;
/*!40103 SET TIME_ZONE='+00:00' */;
/*!40014 SET @OLD_UNIQUE_CHECKS=@@UNIQUE_CHECKS, UNIQUE_CHECKS=0 */;
/*!40014 SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0 */;
/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;
/*!40111 SET @OLD_SQL_NOTES=@@SQL_NOTES, SQL_NOTES=0 */;

--
-- Table structure for table `AI_model_metrics`
--

DROP TABLE IF EXISTS `AI_model_metrics`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `AI_model_metrics` (
  `AI_model_metrics_id` int(11) NOT NULL AUTO_INCREMENT COMMENT '현재 테이블 id',
  `version_name` varchar(50) NOT NULL COMMENT '모델 버전(X축)',
  `model_algorithm` varchar(100) NOT NULL COMMENT '알고리즘 명',
  `trained_at` datetime NOT NULL COMMENT '훈련 일시',
  `hyperparameters` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL COMMENT '튜닝 설정값',
  `tp_count` int(11) NOT NULL COMMENT '실제 값: 성공 / 예측 값: 성공',
  `tn_count` int(11) NOT NULL COMMENT '실제 값: 실패 / 예측 값: 실패',
  `fp_count` int(11) NOT NULL COMMENT '실제 값: 실패 / 예측 값: 성공',
  `fn_count` int(11) NOT NULL COMMENT '실제 값: 성공 / 예측 값: 실패',
  `accuracy` double NOT NULL COMMENT '정확도(Y축)',
  `precision` double NOT NULL COMMENT '정정밀도(Y축)',
  `f1_score` double NOT NULL COMMENT 'F1 스코어(Y축)',
  `is_active` tinyint(1) NOT NULL DEFAULT 0 COMMENT '실서버 가동 여부',
  PRIMARY KEY (`AI_model_metrics_id`),
  UNIQUE KEY `AI_model_metrics_id` (`AI_model_metrics_id`),
  UNIQUE KEY `version_name` (`version_name`)
) ENGINE=InnoDB AUTO_INCREMENT=5 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `ai_threshold_config`
--

DROP TABLE IF EXISTS `ai_threshold_config`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `ai_threshold_config` (
  `config_id` int(11) NOT NULL AUTO_INCREMENT COMMENT '설정 테이블 id',
  `black_limit` int(11) NOT NULL DEFAULT 70 COMMENT '블랙리스트 확정 임계값',
  `black_doubt_limit` int(11) NOT NULL DEFAULT 51 COMMENT '블랙리스트 의심 임계값',
  `white_doubt_limit` int(11) NOT NULL DEFAULT 31 COMMENT '화이트리스트 의심 임계값',
  `updated_at` datetime NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp() COMMENT '최근 설정 변경 시간',
  PRIMARY KEY (`config_id`)
) ENGINE=InnoDB AUTO_INCREMENT=8 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `blacklist_addr`
--

DROP TABLE IF EXISTS `blacklist_addr`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `blacklist_addr` (
  `blacklist_id` int(11) NOT NULL AUTO_INCREMENT COMMENT '현재 테이블 id',
  `blacklist_domain` varchar(255) NOT NULL COMMENT '접근 금지(블랙 리스트) 사이트 도메인',
  `deleted_at` date DEFAULT NULL COMMENT '접근 금지 사이트 임시 삭제 일자(5년 보관 후 자동 삭제)',
  `source` varchar(50) NOT NULL DEFAULT 'USER' COMMENT '출처 구분 (수동, ai, 의심)',
  `ai_score` double DEFAULT -1 COMMENT 'AI 판별 점수',
  `added_by_emp_id` int(11) DEFAULT NULL COMMENT '수동 추가한 관리자의 사원번호 (employees 참조)',
  `description` varchar(255) DEFAULT NULL COMMENT '수동 차단 사유 / 도메인 설명',
  `added_at` datetime NOT NULL DEFAULT current_timestamp() COMMENT '정책 추가 시간',
  PRIMARY KEY (`blacklist_id`),
  KEY `fk_blacklist_added_by` (`added_by_emp_id`),
  CONSTRAINT `fk_blacklist_added_by` FOREIGN KEY (`added_by_emp_id`) REFERENCES `employees` (`employee_number`) ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB AUTO_INCREMENT=3610 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `django_migrations`
--

DROP TABLE IF EXISTS `django_migrations`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `django_migrations` (
  `id` bigint(20) NOT NULL AUTO_INCREMENT,
  `app` varchar(255) NOT NULL,
  `name` varchar(255) NOT NULL,
  `applied` datetime(6) NOT NULL,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB AUTO_INCREMENT=21 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `employee_status_codes`
--

DROP TABLE IF EXISTS `employee_status_codes`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `employee_status_codes` (
  `status_code` int(11) NOT NULL COMMENT '상태 코드 (PK)',
  `status_name` varchar(50) NOT NULL COMMENT '시스템 영문 상태명 (예: ACTIVE)',
  `display_name` varchar(50) NOT NULL COMMENT '프론트엔드 표시용 한글명 (예: 정상)',
  `description` varchar(255) DEFAULT NULL COMMENT '상태에 대한 상세 설명',
  PRIMARY KEY (`status_code`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `employees`
--

DROP TABLE IF EXISTS `employees`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `employees` (
  `employee_number` int(11) NOT NULL AUTO_INCREMENT,
  `employee_id` varchar(50) NOT NULL,
  `hire_date` date NOT NULL,
  `deleted_at` date DEFAULT NULL,
  `email` varchar(255) NOT NULL,
  `address` varchar(255) NOT NULL,
  `phone_number` varchar(11) NOT NULL,
  `jumin_no` varchar(255) NOT NULL,
  `jumin_no_hash` char(64) DEFAULT NULL,
  `is_manager` tinyint(1) NOT NULL,
  `status_code` int(11) NOT NULL DEFAULT 10 COMMENT '사원 상태 코드 (employee_status_codes 참조)',
  `name` varchar(255) NOT NULL,
  `password` varchar(255) NOT NULL,
  `otp_secret` varchar(255) DEFAULT NULL,
  PRIMARY KEY (`employee_number`),
  UNIQUE KEY `employee_id` (`employee_id`),
  UNIQUE KEY `email` (`email`),
  UNIQUE KEY `phone_number` (`phone_number`),
  UNIQUE KEY `jumin_no_hash_uniq` (`jumin_no_hash`),
  KEY `fk_emp_status` (`status_code`),
  CONSTRAINT `fk_emp_status` FOREIGN KEY (`status_code`) REFERENCES `employee_status_codes` (`status_code`) ON DELETE NO ACTION ON UPDATE CASCADE
) ENGINE=InnoDB AUTO_INCREMENT=409 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `employees_backup_20261110`
--

DROP TABLE IF EXISTS `employees_backup_20261110`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `employees_backup_20261110` (
  `employee_number` int(11) NOT NULL DEFAULT 0,
  `employee_id` varchar(50) NOT NULL,
  `hire_date` date NOT NULL,
  `deleted_at` date DEFAULT NULL,
  `email` varchar(255) NOT NULL,
  `address` varchar(255) NOT NULL,
  `phone_number` varchar(11) NOT NULL,
  `jumin_no` varchar(13) NOT NULL,
  `is_manager` tinyint(1) NOT NULL,
  `status_code` int(11) NOT NULL DEFAULT 10 COMMENT '사원 상태 코드 (employee_status_codes 참조)',
  `name` varchar(255) NOT NULL,
  `password` varchar(255) NOT NULL,
  `otp_secret` varchar(128) DEFAULT NULL COMMENT '구글 OTP 2차 인증용 시크릿 키'
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `eqp_run_time`
--

DROP TABLE IF EXISTS `eqp_run_time`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `eqp_run_time` (
  `eqp_run_time_id` int(11) NOT NULL AUTO_INCREMENT COMMENT 'eqp_run_time의 id',
  `work_start_time` time NOT NULL COMMENT '출근 시간',
  `work_end_time` time NOT NULL COMMENT '퇴근 시간',
  `waiting_time` time NOT NULL COMMENT '대기 시간 주기',
  PRIMARY KEY (`eqp_run_time_id`)
) ENGINE=InnoDB AUTO_INCREMENT=2 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `fixed_blacklist_addr`
--

DROP TABLE IF EXISTS `fixed_blacklist_addr`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `fixed_blacklist_addr` (
  `fixed_blacklist_id` int(11) NOT NULL AUTO_INCREMENT COMMENT '현재 테이블 id',
  `fixed_blacklist_domain` varchar(255) NOT NULL COMMENT '깃허브에서 내려받은 ai 교육용 blacklist 도메인',
  PRIMARY KEY (`fixed_blacklist_id`)
) ENGINE=InnoDB AUTO_INCREMENT=40001 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `fixed_whitelist_addr`
--

DROP TABLE IF EXISTS `fixed_whitelist_addr`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `fixed_whitelist_addr` (
  `fixed_whitelist_id` int(11) NOT NULL AUTO_INCREMENT COMMENT '현재 테이블 id',
  `fixed_whitelist_domain` varchar(255) NOT NULL COMMENT '깃허브에서 내려받은 ai 교육용 whitelist 도메인',
  PRIMARY KEY (`fixed_whitelist_id`)
) ENGINE=InnoDB AUTO_INCREMENT=40001 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `online_ip_mac_mismatch_log`
--

DROP TABLE IF EXISTS `online_ip_mac_mismatch_log`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `online_ip_mac_mismatch_log` (
  `online_ip_mac_mismatch_log_id` int(11) NOT NULL AUTO_INCREMENT COMMENT '현재 테이블 id',
  `online_list_log_id` int(11) NOT NULL COMMENT 'online_list_log 테이블 참조',
  `mismatch_mac_addr` varchar(17) NOT NULL COMMENT '맞지 않은 MAC주소',
  `insert_time` datetime NOT NULL DEFAULT current_timestamp() COMMENT '데이터가 추가된 시간(5년 보관 후 자동 삭제)',
  PRIMARY KEY (`online_ip_mac_mismatch_log_id`),
  KEY `online_list_log_id` (`online_list_log_id`),
  CONSTRAINT `online_ip_mac_mismatch_log_ibfk_1` FOREIGN KEY (`online_list_log_id`) REFERENCES `online_list_log` (`online_list_log_id`) ON DELETE CASCADE
) ENGINE=InnoDB AUTO_INCREMENT=11 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `online_list`
--

DROP TABLE IF EXISTS `online_list`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `online_list` (
  `employee_id` int(11) NOT NULL COMMENT '사원 번호, employees 테이블 참조',
  `online_ip` int(11) NOT NULL COMMENT '내부망에서 접속 중인 PC ip 뒷번호',
  `login_time` datetime NOT NULL DEFAULT current_timestamp() COMMENT '접속한 시간',
  `online_mac_addr` varchar(17) NOT NULL COMMENT '내부망에서 접속 중인 PC 맥주소',
  PRIMARY KEY (`employee_id`),
  UNIQUE KEY `idx_unique_online_ip` (`online_ip`) COMMENT '단일 IP에는 하나의 세션만 존재하도록 강제',
  CONSTRAINT `online_list_ibfk_1` FOREIGN KEY (`employee_id`) REFERENCES `employees` (`employee_number`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `online_list_log`
--

DROP TABLE IF EXISTS `online_list_log`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `online_list_log` (
  `online_list_log_id` int(11) NOT NULL AUTO_INCREMENT COMMENT '현재 테이블 id',
  `employee_id` int(11) NOT NULL COMMENT '사원 번호, employees 테이블 참조',
  `online_ip` int(11) NOT NULL COMMENT '내부망에서 접속 중인 PC ip 뒷번호',
  `login_time` datetime NOT NULL DEFAULT current_timestamp() COMMENT '접속한 시간(5년 보관 후 자동 삭제)',
  `online_mac_addr` varchar(17) NOT NULL COMMENT '내부망에서 접속 중인 PC 맥주소',
  PRIMARY KEY (`online_list_log_id`),
  KEY `employee_id` (`employee_id`),
  CONSTRAINT `online_list_log_ibfk_1` FOREIGN KEY (`employee_id`) REFERENCES `employees` (`employee_number`) ON DELETE CASCADE
) ENGINE=InnoDB AUTO_INCREMENT=1706 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `prospective_members`
--

DROP TABLE IF EXISTS `prospective_members`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `prospective_members` (
  `members_table_id` int(11) NOT NULL AUTO_INCREMENT COMMENT '테이블 id',
  `member_id` varchar(50) NOT NULL COMMENT '가입 요청 아이디',
  `password` varchar(255) NOT NULL COMMENT '가입 요청 비밀번호',
  `name` varchar(255) NOT NULL COMMENT '가입 희망자 이름',
  `date_of_request` date NOT NULL DEFAULT current_timestamp() COMMENT '가입 요청 일자(한달 후 자동 삭제)',
  `email` varchar(255) NOT NULL COMMENT '이메일',
  `address` varchar(255) NOT NULL COMMENT '실제 주소',
  `phone_number` char(11) NOT NULL COMMENT '휴대 전화 번호',
  `jumin_no` varchar(255) NOT NULL,
  `jumin_no_hash` char(64) DEFAULT NULL,
  PRIMARY KEY (`members_table_id`),
  UNIQUE KEY `member_id` (`member_id`),
  UNIQUE KEY `email` (`email`),
  UNIQUE KEY `phone_number` (`phone_number`),
  UNIQUE KEY `jumin_no_hash_uniq` (`jumin_no_hash`)
) ENGINE=InnoDB AUTO_INCREMENT=19 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `prospective_members_backup_20261110`
--

DROP TABLE IF EXISTS `prospective_members_backup_20261110`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `prospective_members_backup_20261110` (
  `members_table_id` int(11) NOT NULL DEFAULT 0 COMMENT '테이블 id',
  `member_id` varchar(50) NOT NULL COMMENT '가입 요청 아이디',
  `password` varchar(255) NOT NULL COMMENT '가입 요청 비밀번호',
  `name` varchar(255) NOT NULL COMMENT '가입 희망자 이름',
  `date_of_request` date NOT NULL DEFAULT current_timestamp() COMMENT '가입 요청 일자(한달 후 자동 삭제)',
  `email` varchar(255) NOT NULL COMMENT '이메일',
  `address` varchar(255) NOT NULL COMMENT '실제 주소',
  `phone_number` char(11) NOT NULL COMMENT '휴대 전화 번호',
  `jumin_no` char(13) NOT NULL COMMENT '주민 번호'
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `unauth_threat_log`
--

DROP TABLE IF EXISTS `unauth_threat_log`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `unauth_threat_log` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `ip_address` varchar(45) NOT NULL COMMENT '출발지 IP',
  `mac_address` varchar(17) NOT NULL COMMENT '출발지 MAC (스푸핑 의심)',
  `threat_type` varchar(50) NOT NULL COMMENT '위협 종류 (DGA_NXDOMAIN, MAC_SPOOFING 등)',
  `target_info` varchar(255) DEFAULT NULL COMMENT '요청한 도메인 또는 패킷 페이로드',
  `detected_at` datetime DEFAULT current_timestamp() COMMENT '탐지 시간',
  `action_taken` varchar(20) DEFAULT 'BLOCKED' COMMENT '대응 조치',
  PRIMARY KEY (`id`),
  KEY `idx_detected_at` (`detected_at`),
  KEY `idx_threat_type` (`threat_type`)
) ENGINE=InnoDB AUTO_INCREMENT=2 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='미인증 단말 보안 위협 탐지 로그';
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `web_access_log`
--

DROP TABLE IF EXISTS `web_access_log`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `web_access_log` (
  `web_access_log_id` int(11) NOT NULL AUTO_INCREMENT COMMENT '통합 웹 접근 로그 id',
  `online_list_log_id` int(11) NOT NULL COMMENT 'online_list_log 참조',
  `target_url` varchar(255) NOT NULL COMMENT '접근한 도메인/URL',
  `access_flag` varchar(50) NOT NULL COMMENT '접근 상태 분류 (예: 정상, 블랙리스트 등)',
  `ai_score` double DEFAULT -1 COMMENT 'AI 차단 시 위험도 점수 (해당 없으면 -1)',
  `access_time` datetime NOT NULL DEFAULT current_timestamp() COMMENT '접근 시간(5년 보관 후 자동 삭제)',
  `ai_status_code` int(11) DEFAULT 0 COMMENT 'AI 상세 판정 코드 (3:차단, 4:블랙의심, 5:화이트의심, 6:안전)',
  PRIMARY KEY (`web_access_log_id`),
  KEY `online_list_log_id` (`online_list_log_id`),
  CONSTRAINT `web_access_log_ibfk_1` FOREIGN KEY (`online_list_log_id`) REFERENCES `online_list_log` (`online_list_log_id`) ON DELETE CASCADE
) ENGINE=InnoDB AUTO_INCREMENT=18428 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `whitelist_addr`
--

DROP TABLE IF EXISTS `whitelist_addr`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!40101 SET character_set_client = utf8 */;
CREATE TABLE `whitelist_addr` (
  `whitelist_id` int(11) NOT NULL AUTO_INCREMENT COMMENT '현재 테이블 id',
  `whitelist_domain` varchar(255) NOT NULL COMMENT '화이트 리스트 사이트 도메인',
  `deleted_at` date DEFAULT NULL COMMENT '화이트 리스트 사이트 임시 삭제 일자(5년 보관 후 자동 삭제)',
  `is_protected` tinyint(1) NOT NULL DEFAULT 0 COMMENT '데이터 보호 처리',
  `source` varchar(50) NOT NULL DEFAULT 'USER' COMMENT '출처 구분 (수동, ai, 의심)',
  `ai_score` double DEFAULT -1 COMMENT 'AI 판별 점수',
  `added_by_emp_id` int(11) DEFAULT NULL COMMENT '수동 추가한 관리자의 사원번호 (employees 참조)',
  `description` varchar(255) DEFAULT NULL COMMENT '수동 등록 사유 / 도메인 설명',
  `added_at` datetime NOT NULL DEFAULT current_timestamp() COMMENT '정책 추가 시간',
  PRIMARY KEY (`whitelist_id`),
  KEY `fk_whitelist_added_by` (`added_by_emp_id`),
  CONSTRAINT `fk_whitelist_added_by` FOREIGN KEY (`added_by_emp_id`) REFERENCES `employees` (`employee_number`) ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB AUTO_INCREMENT=9573 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!40103 SET TIME_ZONE=@OLD_TIME_ZONE */;

/*!40101 SET SQL_MODE=@OLD_SQL_MODE */;
/*!40014 SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS */;
/*!40014 SET UNIQUE_CHECKS=@OLD_UNIQUE_CHECKS */;
/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;
/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;
/*!40111 SET SQL_NOTES=@OLD_SQL_NOTES */;

-- Dump completed on 2026-11-20 18:15:23
