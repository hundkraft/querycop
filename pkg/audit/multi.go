package audit

// MultiLogger は複数のLoggerに同時書き込みする。
type MultiLogger struct {
	loggers []Logger
}

func NewMultiLogger(loggers ...Logger) *MultiLogger {
	return &MultiLogger{loggers: loggers}
}

func (m *MultiLogger) Log(entry Entry) error {
	var firstErr error
	for _, l := range m.loggers {
		if err := l.Log(entry); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Query の実装はビルドタグで分かれる (OSS-SPLIT S1):
// multi_pro.go (FileLogger 優先) / multi_community.go (先頭 logger のみ)。
// *FileLogger への型 assert が community ビルドでは解決できないため。

func (m *MultiLogger) Close() error {
	var firstErr error
	for _, l := range m.loggers {
		if err := l.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
