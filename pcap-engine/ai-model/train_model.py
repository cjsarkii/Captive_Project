import requests  # 💡 [교체됨] socket 대신 HTTP 통신을 위해 사용
import json
import time
import pandas as pd
import joblib
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import make_pipeline
from sklearn.metrics import classification_report

# 💡 [수정] Waitress로 감싼 test.py의 올바른 API 엔드포인트 세팅
WEB_SERVER_API_URL = "http://192.168.3.23:8080/api/training_data"

def fetch_training_data_with_retry():
    """test.py가 켜질 때까지 기다렸다가(방어 로직) 데이터를 받아오는 함수"""
    print("[1/4] 웹 서버(test.py)에 학습 데이터 요청 중...")
    
    while True:
        try:
            # 💡 [교체됨] 복잡한 소켓 while 루프를 requests 한 줄로 깔끔하게 정리!
            response = requests.get(WEB_SERVER_API_URL, timeout=5)
            
            if response.status_code == 200:
                json_data = response.json()
                print(" -> [성공] 데이터를 성공적으로 수신했습니다!")
                return json_data
            else:
                print(f" -> [!] 웹 서버 응답 에러 (상태코드: {response.status_code}). 5초 후 재시도...")
                
        except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
            print(f" -> [대기 중] 웹 서버({WEB_SERVER_API_URL})가 아직 켜져있지 않거나 응답이 없습니다. 5초 후 재시도...")
        except json.JSONDecodeError:
            print(" -> [오류] 데이터 파싱 실패. 5초 후 재시도...")
            
        time.sleep(5) # 에러 시 5초 대기 후 무한 재시도

def build_dataframe(json_data):
    """JSON 데이터를 Pandas DataFrame으로 변환 및 라벨링"""
    white_df = pd.DataFrame({"domain": json_data.get("white", [])})
    white_df["label"] = 0  # 0: 정상
    
    black_df = pd.DataFrame({"domain": json_data.get("black", [])})
    black_df["label"] = 1  # 1: 악성
    
    df = pd.concat([white_df, black_df], ignore_index=True).dropna()
    return df

def main():
    print("="*50)
    print(" 🚀 AI 도메인 판별 모델 학습 파이프라인 가동")
    print("="*50)
    
    # 1. 데이터 로드 (무한 재시도 방어 로직 통과 후)
    json_data = fetch_training_data_with_retry()
    df = build_dataframe(json_data)
    
    total_len = len(df)
    print(f"\n -> 총 {total_len}개의 도메인 데이터 준비 완료.")
    
    if total_len == 0:
        print("[!] 학습할 데이터가 없어 종료합니다.")
        return

    # 2. 데이터 분할
    X_train, X_test, y_train, y_test = train_test_split(
        df['domain'], df['label'], test_size=0.2, random_state=42
    )

    # 3. N-gram 추출기 및 AI 모델 세팅
    print("\n[2/4] N-gram 분석기 및 머신러닝 알고리즘 세팅 중...")
    model = make_pipeline(
        TfidfVectorizer(analyzer='char', ngram_range=(2, 3)),
        RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
    )

    # 4. 모델 훈련
    print("[3/4] AI 훈련 시작 (수 초 소요됩니다)...")
    model.fit(X_train, y_train)

    # 5. 모의고사 채점
    print("\n[4/4] 학습되지 않은 20% 데이터로 성능 검증 중...")
    y_pred = model.predict(X_test)
    
    print("\n============= 📊 AI 성능 리포트 =============")
    print(classification_report(y_test, y_pred, target_names=['White(정상)', 'Black(악성)']))
    print("=============================================")

    # 6. 모델 저장
    model_filename = 'ai_model.pkl'
    joblib.dump(model, model_filename)
    print(f"\n[완료] 학습된 AI 뇌가 '{model_filename}' 파일로 저장되었습니다!")

if __name__ == "__main__":
    main()