package server

import "fmt"

func (configuration *Config) preRegisteredClientIDMetadataDocuments() []ClientMetadata {
	if len(configuration.PreRegisteredClientIDMetadataDocuments) > 0 {
		return configuration.PreRegisteredClientIDMetadataDocuments
	}
	return configuration.PreRegisteredClientMetadata
}

func validatePreRegisteredClientIDMetadataDocuments(configuration *Config) error {
	if len(configuration.PreRegisteredClientIDMetadataDocuments) > 0 && len(configuration.PreRegisteredClientMetadata) > 0 {
		return fmt.Errorf("PreRegisteredClientIDMetadataDocuments and PreRegisteredClientMetadata cannot be combined")
	}
	documents := configuration.preRegisteredClientIDMetadataDocuments()
	if len(documents) > 0 && !configuration.EnableClientIDMetadataDocuments {
		return fmt.Errorf("PreRegisteredClientIDMetadataDocuments requires EnableClientIDMetadataDocuments")
	}
	seen := make(map[string]bool, len(documents))
	for i := range documents {
		metadata := &documents[i]
		if !isClientIDMetadataDocumentURL(metadata.ClientID) {
			return fmt.Errorf("PreRegisteredClientIDMetadataDocuments[%d]: invalid CIMD client_id", i)
		}
		if seen[metadata.ClientID] {
			return fmt.Errorf("PreRegisteredClientIDMetadataDocuments[%d]: duplicate client_id", i)
		}
		seen[metadata.ClientID] = true
		if err := validateClientMetadata(metadata); err != nil {
			return fmt.Errorf("PreRegisteredClientIDMetadataDocuments[%d]: %w", i, err)
		}
	}
	return nil
}
