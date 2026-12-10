package providers

import (
	"github.com/better-go-auth/goauth/src/common/interfaces"
	"github.com/better-go-auth/goauth/src/common/middleware"
	sec_storage "github.com/better-go-auth/goauth/src/providers/sec-storage"
)

type IProviderS struct {
	// Infrastructure
	SecondaryStorage sec_storage.SecondaryStorage // used for blacklisting session

	MiddleWare middleware.IAuthMiddleware
	TxManager  interfaces.ITransactionManager
}

func NewProvider(secStore sec_storage.SecondaryStorage, mdlware middleware.IAuthMiddleware, txMgr interfaces.ITransactionManager) *IProviderS {
	return &IProviderS{
		SecondaryStorage: secStore,
		MiddleWare:       mdlware,
		TxManager:        txMgr,
	}
}
