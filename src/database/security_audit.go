package database

import "log"

// SetDecryptFailureHandler installs the process-owned structured security
// event writer for rows that cannot be decrypted.
func (s *Store) SetDecryptFailureHandler(handler func(table, rowID string)) {
	if s == nil {
		return
	}
	s.decryptAuditMu.Lock()
	s.decryptAudit = handler
	s.decryptAuditMu.Unlock()
}

func (s *Store) recordDecryptFailure(table, rowID string) {
	log.Printf("security.decrypt_failed table=%s row_id=%s", table, rowID)
	if s == nil {
		return
	}
	s.decryptAuditMu.RLock()
	handler := s.decryptAudit
	s.decryptAuditMu.RUnlock()
	if handler != nil {
		handler(table, rowID)
	}
}
