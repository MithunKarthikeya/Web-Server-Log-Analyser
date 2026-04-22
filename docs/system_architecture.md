# Web Log Analyzer - System Architecture Diagram

## Proposed Methodology

```mermaid
graph TD
    %% Data Sources
    A[Raw Web Logs<br/>Apache/Nginx Access Logs] --> B[Log Parser]
    C[IP Intelligence APIs<br/>GeoIP, WHOIS, VirusTotal] --> D[Enrichment Engine]
    E[Threat Feeds<br/>Malicious IPs/URLs] --> D
    
    %% Data Processing Pipeline
    B --> F[Data Cleaning<br/>- Filter invalid entries<br/>- Extract structured fields]
    F --> G[Format Conversion<br/>Raw Text to Parquet]
    G --> H[Spark Cluster<br/>Distributed Processing]
    
    %% Analysis Modules
    H --> I[Traffic Analysis<br/>- Top URLs/IPs<br/>- Status Distribution<br/>- Peak Hours]
    H --> J[Anomaly Detection<br/>- Z-score Analysis<br/>- MAD Detection<br/>- Frequency Outliers]
    H --> K[Security Analysis<br/>- Suspicious IP Detection<br/>- Threat Intelligence<br/>- Pattern Recognition]
    
    %% Enrichment Pipeline
    D --> L[Geo Location<br/>Country/City Mapping]
    D --> M[WHOIS Data<br/>Domain Information]
    D --> N[Threat Scoring<br/>VirusTotal Integration]
    
    %% Model/Algorithm Components
    I --> O[Statistical Models<br/>- Frequency Analysis<br/>- Time Series]
    J --> P[ML Algorithms<br/>- Outlier Detection<br/>- Clustering]
    K --> Q[Rule-based Engine<br/>- Pattern Matching<br/>- Threshold Rules]
    
    %% Decision Logic
    P --> R{Anomaly Score<br/>Check Threshold}
    R -->|High Score| S[Alert Generation]
    R -->|Normal| T[Log Entry]
    
    Q --> U{Threat Level<br/>Assessment}
    U -->|Malicious| V[Security Alert]
    U -->|Suspicious| W[Enhanced Monitoring]
    U -->|Clean| X[Normal Processing]
    
    %% Output and Visualization
    O --> Y[Analytics Dashboard<br/>Streamlit Web Interface]
    L --> Y
    M --> Y
    N --> Y
    S --> Y
    V --> Y
    
    Y --> Z[Visualizations<br/>- Traffic Charts<br/>- Geographic Maps<br/>- Anomaly Plots<br/>- Security Metrics]
    
    %% Storage Layers
    H --> AA[Processed Data<br/>Parquet Files]
    Y --> BB[Dashboard State<br/>Session Data]
    Z --> CC[Generated Reports<br/>PNG/HTML Files]
    
    %% External Interfaces
    Y --> DD[User Interface<br/>Web Browser]
    AA --> EE[Data Archive<br/>Long-term Storage]
    
    %% Styling
    classDef dataSource fill:#e1f5fe
    classDef processing fill:#f3e5f5
    classDef analysis fill:#e8f5e8
    classDef enrichment fill:#fff3e0
    classDef decision fill:#fce4ec
    classDef output fill:#f1f8e9
    classDef storage fill:#f5f5f5
    
    class A,C,E dataSource
    class B,F,G,H processing
    class I,J,K,O,P,Q analysis
    class D,L,M,N enrichment
    class R,U decision
    class Y,Z,DD output
    class AA,BB,CC,EE storage
```

## Architecture Components Explained

### 1. Data Ingestion Layer
- **Raw Web Logs**: Apache/Nginx access logs in Common/Combined Log Format
- **IP Intelligence APIs**: External services for threat intelligence
- **Threat Feeds**: Pre-defined lists of malicious IPs and URLs

### 2. Data Processing Pipeline
- **Log Parser**: Regex-based extraction of IP, timestamp, request, status, size
- **Data Cleaning**: Filter invalid entries, standardize formats
- **Format Conversion**: Transform raw text to optimized Parquet format
- **Spark Cluster**: Distributed processing for large-scale log analysis

### 3. Analysis Modules
- **Traffic Analysis**: Statistical analysis of web traffic patterns
- **Anomaly Detection**: Machine learning-based outlier detection
- **Security Analysis**: Threat detection and pattern recognition

### 4. Intelligence Enrichment
- **Geo Location**: IP-to-geographic location mapping
- **WHOIS Data**: Domain and IP ownership information
- **Threat Scoring**: Integration with VirusTotal and other security services

### 5. Decision Logic
- **Anomaly Scoring**: Threshold-based alert generation
- **Threat Assessment**: Multi-level security classification

### 6. Output and Visualization
- **Analytics Dashboard**: Real-time Streamlit web interface
- **Visualizations**: Charts, maps, and security metrics
- **Report Generation**: Automated report creation

### 7. Storage Layers
- **Processed Data**: Parquet files for efficient querying
- **Dashboard State**: Session and configuration data
- **Generated Reports**: Long-term storage of analytics outputs

## Data Flow

1. **Ingestion**: Raw logs are parsed and cleaned
2. **Processing**: Clean data is converted to Parquet and processed by Spark
3. **Analysis**: Multiple analysis modules run in parallel
4. **Enrichment**: External APIs provide additional context
5. **Decision**: Rule-based and ML models determine actions
6. **Visualization**: Results are displayed in interactive dashboard
7. **Storage**: Processed data and reports are archived

## Technology Stack

- **Processing**: Apache Spark (PySpark)
- **Storage**: Parquet format, HDFS support
- **Visualization**: Matplotlib, Streamlit
- **Intelligence**: IPWhois, Python-Whois, VirusTotal API
- **Interface**: Web-based dashboard with REST API capabilities
