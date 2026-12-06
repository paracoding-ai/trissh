# Builds the test-vector generator against this tree's libssh.a. Use from the top of a
# configured and built tree:
#   make -f Makefile -f regress/misc/trissh-vectors/vectors.mk trissh-vectors
TV=regress/misc/trissh-vectors

$(TV)/trissh-vectors$(EXEEXT): $(LIBCOMPAT) libssh.a $(TV)/trissh-vectors.o
	$(LD) -o $@ $(TV)/trissh-vectors.o $(LDFLAGS) -lssh -lopenbsd-compat $(LIBS) $(CHANNELLIBS)

trissh-vectors: $(TV)/trissh-vectors$(EXEEXT)
