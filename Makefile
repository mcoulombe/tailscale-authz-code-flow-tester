BINARY = builds/hydralisk

.PHONY: dev run clean

dev:
	go build -o $(BINARY) ./cmd

run: dev
	$(BINARY) $(ARGS)

clean:
	rm -rf builds/
