/* global describe, it, expect, before */
/* jshint expr: true */

var chai = require('chai')
  , authenticate = require('../../lib/middleware/authenticate')
  , Passport = require('../..').Passport;


describe('middleware/authenticate', function() {

  describe('reusing one options object to create multiple middleware', function() {

    function FailStrategy() {
    }
    FailStrategy.prototype.authenticate = function() {
      this.fail({ type: 'notice', message: 'Invalid password' });
    };

    function SuccessStrategy() {
    }
    SuccessStrategy.prototype.authenticate = function() {
      this.success({ id: '1', username: 'jaredhanson' }, { type: 'info', message: 'Welcome!' });
    };

    var passport = new Passport();
    passport.use('fail', new FailStrategy());
    passport.use('success', new SuccessStrategy());

    // A single options object is shared between two middleware created from
    // it.  The object intentionally uses object-form flash options without an
    // explicit type, which is the form the implementation previously mutated
    // by writing a default `type` onto it while handling a request.
    var sharedOptions = {
      failureFlash: { message: 'Try again' },
      failureMessage: true,
      successFlash: { message: 'OK' },
      successMessage: true
    };
    var failureMiddleware = authenticate(passport, 'fail', sharedOptions);
    var successMiddleware = authenticate(passport, 'success', sharedOptions);

    describe('handling a failed request with the first middleware', function() {
      var request, response;

      before(function(done) {
        chai.connect.use('express', failureMiddleware)
          .req(function(req) {
            request = req;
            req.session = {};
            req.flash = function(type, msg) {
              this.message = { type: type, msg: msg };
            };
          })
          .end(function(res) {
            response = res;
            done();
          })
          .dispatch();
      });

      it('should flash with the default failure type', function() {
        expect(request.message.type).to.equal('error');
        expect(request.message.msg).to.equal('Try again');
      });

      it('should add the strategy message to the session', function() {
        expect(request.session.messages).to.have.length(1);
        expect(request.session.messages[0]).to.equal('Invalid password');
      });

      it('should not mutate the shared options object', function() {
        expect(sharedOptions.failureFlash).to.deep.equal({ message: 'Try again' });
        expect(sharedOptions.successFlash).to.deep.equal({ message: 'OK' });
        expect(sharedOptions.failureFlash).to.not.have.property('type');
        expect(sharedOptions.successFlash).to.not.have.property('type');
      });
    });

    describe('handling a successful request with the second middleware', function() {
      var request;

      before(function(done) {
        chai.connect.use(successMiddleware)
          .req(function(req) {
            request = req;
            req.session = {};
            req.logIn = function(user, options, done) {
              this.user = user;
              done();
            };
            req.flash = function(type, msg) {
              this.message = { type: type, msg: msg };
            };
          })
          .next(function() {
            done();
          })
          .dispatch();
      });

      it('should flash with the default success type', function() {
        expect(request.message.type).to.equal('success');
        expect(request.message.msg).to.equal('OK');
      });

      it('should add the strategy message to the session', function() {
        expect(request.session.messages).to.have.length(1);
        expect(request.session.messages[0]).to.equal('Welcome!');
      });

      it('should not mutate the shared options object', function() {
        expect(sharedOptions.failureFlash).to.deep.equal({ message: 'Try again' });
        expect(sharedOptions.successFlash).to.deep.equal({ message: 'OK' });
      });
    });

    describe('handling another failed request with the first middleware', function() {
      var request, response;

      before(function(done) {
        chai.connect.use('express', failureMiddleware)
          .req(function(req) {
            request = req;
            req.session = {};
            req.flash = function(type, msg) {
              this.message = { type: type, msg: msg };
            };
          })
          .end(function(res) {
            response = res;
            done();
          })
          .dispatch();
      });

      it('should flash identically to the first request', function() {
        expect(request.message.type).to.equal('error');
        expect(request.message.msg).to.equal('Try again');
      });

      it('should not leak session messages between requests', function() {
        expect(request.session.messages).to.have.length(1);
        expect(request.session.messages[0]).to.equal('Invalid password');
      });
    });

    describe('sharing a string-form flash option between middleware', function() {
      var options = { failureFlash: 'Wrong credentials', successFlash: 'Login complete' };
      var failMiddleware = authenticate(passport, 'fail', options);
      var okMiddleware = authenticate(passport, 'success', options);

      var failRequest, okRequest;

      before(function(done) {
        var remaining = 2;
        function finished() {
          remaining -= 1;
          if (remaining === 0) { done(); }
        }

        chai.connect.use('express', failMiddleware)
          .req(function(req) {
            failRequest = req;
            req.session = {};
            req.flash = function(type, msg) {
              this.message = { type: type, msg: msg };
            };
          })
          .end(finished)
          .dispatch();

        chai.connect.use(okMiddleware)
          .req(function(req) {
            okRequest = req;
            req.session = {};
            req.logIn = function(user, opts, done) {
              this.user = user;
              done();
            };
            req.flash = function(type, msg) {
              this.message = { type: type, msg: msg };
            };
          })
          .next(finished)
          .dispatch();
      });

      it('should flash the failure string with the failure type', function() {
        expect(failRequest.message.type).to.equal('error');
        expect(failRequest.message.msg).to.equal('Wrong credentials');
      });

      it('should flash the success string with the success type', function() {
        expect(okRequest.message.type).to.equal('success');
        expect(okRequest.message.msg).to.equal('Login complete');
      });

      it('should not mutate the shared options object', function() {
        expect(options.failureFlash).to.equal('Wrong credentials');
        expect(options.successFlash).to.equal('Login complete');
      });
    });

  });

});
