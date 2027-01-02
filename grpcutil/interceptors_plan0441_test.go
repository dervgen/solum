package grpcutil

import (
	"testing"

	"google.golang.org/grpc/codes"
)

func TestIsServerErrorCodeFollowsOTelConventions(t *testing.T) {
	t.Parallel()

	if isServerErrorCode(codes.InvalidArgument) || isServerErrorCode(codes.NotFound) || isServerErrorCode(codes.PermissionDenied) {
		t.Fatal("expected client error codes not to be marked as OTel server span Error")
	}
	for _, c := range []codes.Code{codes.Unknown, codes.DeadlineExceeded, codes.Unimplemented, codes.Internal, codes.Unavailable, codes.DataLoss} {
		if !isServerErrorCode(c) {
			t.Fatalf("expected %s to be marked as OTel server span Error", c)
		}
	}
}
