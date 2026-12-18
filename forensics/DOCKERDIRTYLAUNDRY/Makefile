IMAGE_NAME := laundry-service
IMAGE_TAG := latest
ARCHIVE := dist/deployment.tar

.PHONY: build generate test solve inspect clean

build:
	docker build -t $(IMAGE_NAME):$(IMAGE_TAG) -f src/Dockerfile src/

generate: build
	@mkdir -p dist
	docker save -o $(ARCHIVE) $(IMAGE_NAME):$(IMAGE_TAG)

test:
	python3 tests/test_image.py
	python3 tests/test_integrity.py

solve:
	python3 tests/solve.py

inspect:
	docker load -i $(ARCHIVE)
	docker history --no-trunc $(IMAGE_NAME):$(IMAGE_TAG)

clean:
	rm -rf dist/deployment.tar
	docker rmi -f $(IMAGE_NAME):$(IMAGE_TAG) 2>/dev/null || true
