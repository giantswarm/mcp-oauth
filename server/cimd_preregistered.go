package server

import "fmt"

func validatePreRegisteredClientMetadata(cfg *Config) error {
	if len(cfg.PreRegisteredClientMetadata) > 0 && !cfg.EnableClientIDMetadataDocuments {
		return fmt.Errorf("PreRegisteredClientMetadata requires EnableClientIDMetadataDocuments")
	}
	seen := make(map[string]bool, len(cfg.PreRegisteredClientMetadata))
	for i, metadata := range cfg.PreRegisteredClientMetadata {
		if !isClientIDMetadataDocumentURL(metadata.ClientID) {
			return fmt.Errorf("PreRegisteredClientMetadata[%d]: invalid CIMD client_id", i)
		}
		if seen[metadata.ClientID] {
			return fmt.Errorf("PreRegisteredClientMetadata[%d]: duplicate client_id", i)
		}
		seen[metadata.ClientID] = true
		if err := validateClientMetadata(&metadata); err != nil {
			return fmt.Errorf("PreRegisteredClientMetadata[%d]: %w", i, err)
		}
	}
	return nil
}
