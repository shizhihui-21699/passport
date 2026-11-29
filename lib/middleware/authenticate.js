/**
 * Module dependencies.
 */
var http = require('http')
  , IncomingMessageExt = require('../http/request')
  , AuthenticationError = require('../errors/authenticationerror');


/**
 * Compile a flash option into an internal plan, once, when the middleware is
 * created.
 *
 * The flash option may be a boolean (in which case the message and type are
 * left up to the strategy), a string (used as the message, with `defaultType`
 * used as the type), or an object containing optional `type` and `message`
 * properties.  Compilation normalizes all three forms into a single plan,
 * without mutating the options object supplied by the application.
 *
 * @param {Boolean|String|Object} option
 * @param {String} defaultType
 * @return {Object|undefined}
 * @api private
 */
function compileFlash(option, defaultType) {
  if (!option) { return undefined; }

  if (typeof option == 'string') {
    return { type: defaultType, message: option };
  }

  if (option === true) {
    // When the option is simply `true`, the route supplies neither a type nor
    // a message.  Both are resolved at request time from the strategy's info
    // or challenge, falling back to the default type.
    return { useSourceType: true, defaultType: defaultType };
  }

  // An object option supplies an optional type.  When omitted, the default
  // type takes precedence over any type supplied by the strategy.
  return {
    type: option.type || defaultType,
    message: option.message
  };
}

/**
 * Flash a message according to a precompiled `plan`.
 *
 * The type falls back to the type supplied by the strategy (via `info` or
 * `challenge`) and, ultimately, to the plan's default type.  The message
 * falls back to the message supplied by the strategy.  The flash is only
 * emitted when the resulting message is a string, preserving the behavior of
 * strategies that do not provide anything to flash.
 *
 * @param {Object} req
 * @param {Object} plan
 * @param {Object} source
 * @api private
 */
function flashMessage(req, plan, source) {
  var type = plan.useSourceType ? (source.type || plan.defaultType) : plan.type
    , msg = plan.message || source.message || source;

  if (typeof msg == 'string') {
    req.flash(type, msg);
  }
}

/**
 * Push a message into `req.session.messages` according to a precompiled
 * `option`.
 *
 * When the option is the boolean `true`, the message is taken from what the
 * strategy supplied (via `source`); when it is a string, it overrides the
 * strategy-provided message.  Nothing is stored unless the result is a
 * string.
 *
 * @param {Object} req
 * @param {Boolean|String} option
 * @param {Object} source
 * @api private
 */
function sessionMessage(req, option, source) {
  var msg = option;
  if (typeof msg == 'boolean') {
    msg = source.message || source;
  }
  if (typeof msg == 'string') {
    req.session.messages = req.session.messages || [];
    req.session.messages.push(msg);
  }
}

/**
 * Authenticates requests.
 *
 * Applies the `name`ed strategy (or strategies) to the incoming request, in
 * order to authenticate the request.  If authentication is successful, the user
 * will be logged in and populated at `req.user` and a session will be
 * established by default.  If authentication fails, an unauthorized response
 * will be sent.
 *
 * Options:
 *   - `session`          Save login state in session, defaults to _true_
 *   - `successRedirect`  After successful login, redirect to given URL
 *   - `successMessage`   True to store success message in
 *                        req.session.messages, or a string to use as override
 *                        message for success.
 *   - `successFlash`     True to flash success messages or a string to use as a flash
 *                        message for success (overrides any from the strategy itself).
 *   - `failureRedirect`  After failed login, redirect to given URL
 *   - `failureMessage`   True to store failure message in
 *                        req.session.messages, or a string to use as override
 *                        message for failure.
 *   - `failureFlash`     True to flash failure messages or a string to use as a flash
 *                        message for failures (overrides any from the strategy itself).
 *   - `assignProperty`   Assign the object provided by the verify callback to given property
 *
 * An optional `callback` can be supplied to allow the application to override
 * the default manner in which authentication attempts are handled.  The
 * callback has the following signature, where `user` will be set to the
 * authenticated user on a successful authentication attempt, or `false`
 * otherwise.  An optional `info` argument will be passed, containing additional
 * details provided by the strategy's verify callback - this could be information about
 * a successful authentication or a challenge message for a failed authentication.
 * An optional `status` argument will be passed when authentication fails - this could
 * be a HTTP response code for a remote authentication failure or similar.
 *
 *     app.get('/protected', function(req, res, next) {
 *       passport.authenticate('local', function(err, user, info, status) {
 *         if (err) { return next(err) }
 *         if (!user) { return res.redirect('/signin') }
 *         res.redirect('/account');
 *       })(req, res, next);
 *     });
 *
 * Note that if a callback is supplied, it becomes the application's
 * responsibility to log-in the user, establish a session, and otherwise perform
 * the desired operations.
 *
 * Examples:
 *
 *     passport.authenticate('local', { successRedirect: '/', failureRedirect: '/login' });
 *
 *     passport.authenticate('basic', { session: false });
 *
 *     passport.authenticate('twitter');
 *
 * @param {Strategy|String|Array} name
 * @param {Object} options
 * @param {Function} callback
 * @return {Function}
 * @api public
 */
module.exports = function authenticate(passport, name, options, callback) {
  if (typeof options == 'function') {
    callback = options;
    options = {};
  }
  options = options || {};

  var multi = true;

  // Cast `name` to an array, allowing authentication to pass through a chain of
  // strategies.  The first strategy to succeed, redirect, or error will halt
  // the chain.  Authentication failures will proceed through each strategy in
  // series, ultimately failing if all strategies fail.
  //
  // This is typically used on API endpoints to allow clients to authenticate
  // using their preferred choice of Basic, Digest, token-based schemes, etc.
  // It is not feasible to construct a chain of multiple strategies that involve
  // redirection (for example both Facebook and Twitter), since the first one to
  // redirect will halt the chain.
  if (!Array.isArray(name)) {
    name = [ name ];
    multi = false;
  }

  // Compile the options into an internal execution plan, once, when the
  // middleware is created.  Options handling no longer happens per request, and
  // the options object supplied by the application is never mutated.  Options
  // that are not specific to the handling of success or failure outcomes (for
  // example, `session` or strategy-specific options such as `scope`) continue
  // to be passed through untouched to the strategy and to `req#logIn`.
  var plan = {
    failureFlash: compileFlash(options.failureFlash, 'error'),
    failureMessage: options.failureMessage,
    failureRedirect: options.failureRedirect,
    failWithError: options.failWithError,
    successFlash: compileFlash(options.successFlash, 'success'),
    successMessage: options.successMessage,
    assignProperty: options.assignProperty,
    authInfo: options.authInfo,
    successReturnToOrRedirect: options.successReturnToOrRedirect,
    successRedirect: options.successRedirect
  };

  return function authenticate(req, res, next) {
    req.login =
    req.logIn = req.logIn || IncomingMessageExt.logIn;
    req.logout =
    req.logOut = req.logOut || IncomingMessageExt.logOut;
    req.isAuthenticated = req.isAuthenticated || IncomingMessageExt.isAuthenticated;
    req.isUnauthenticated = req.isUnauthenticated || IncomingMessageExt.isUnauthenticated;

    req._sessionManager = passport._sm;

    // accumulator for failures from each strategy in the chain
    var failures = [];

    function allFailed() {
      if (callback) {
        if (!multi) {
          return callback(null, false, failures[0].challenge, failures[0].status);
        } else {
          var challenges = failures.map(function(f) { return f.challenge; });
          var statuses = failures.map(function(f) { return f.status; });
          return callback(null, false, challenges, statuses);
        }
      }

      // Strategies are ordered by priority.  For the purpose of flashing a
      // message, the first failure will be displayed.
      var failure = failures[0] || {}
        , challenge = failure.challenge || {};

      if (plan.failureFlash) {
        flashMessage(req, plan.failureFlash, challenge);
      }
      if (plan.failureMessage) {
        sessionMessage(req, plan.failureMessage, challenge);
      }
      if (plan.failureRedirect) {
        return res.redirect(plan.failureRedirect);
      }

      // When failure handling is not delegated to the application, the default
      // is to respond with 401 Unauthorized.  Note that the WWW-Authenticate
      // header will be set according to the strategies in use (see
      // actions#fail).  If multiple strategies failed, each of their challenges
      // will be included in the response.
      var rchallenge = []
        , rstatus, status;

      for (var j = 0, len = failures.length; j < len; j++) {
        failure = failures[j];
        challenge = failure.challenge;
        status = failure.status;

        rstatus = rstatus || status;
        if (typeof challenge == 'string') {
          rchallenge.push(challenge);
        }
      }

      res.statusCode = rstatus || 401;
      if (res.statusCode == 401 && rchallenge.length) {
        res.setHeader('WWW-Authenticate', rchallenge);
      }
      if (plan.failWithError) {
        return next(new AuthenticationError(http.STATUS_CODES[res.statusCode], rstatus));
      }
      res.end(http.STATUS_CODES[res.statusCode]);
    }

    // Run authorization info through the application-configured transformers,
    // if that functionality has not been disabled via the `authInfo` option.
    // This is shared by the assign-property and log-in success paths.  When
    // disabled, no transform is run and `req.authInfo` is left unset, matching
    // the behavior of the two paths from which this was extracted.
    function transformAuthInfo(info, done) {
      if (plan.authInfo === false) {
        return done(null, undefined, false);
      }
      passport.transformAuthInfo(info, req, function(err, tinfo) {
        if (err) { return done(err); }
        done(null, tinfo, true);
      });
    }

    (function attempt(i) {
      var layer = name[i];
      // If no more strategies exist in the chain, authentication has failed.
      if (!layer) { return allFailed(); }

      // Get the strategy, which will be used as prototype from which to create
      // a new instance.  Action functions will then be bound to the strategy
      // within the context of the HTTP request/response pair.
      var strategy, prototype;
      if (typeof layer.authenticate == 'function') {
        strategy = layer;
      } else {
        prototype = passport._strategy(layer);
        if (!prototype) { return next(new Error('Unknown authentication strategy "' + layer + '"')); }

        strategy = Object.create(prototype);
      }


      // ----- BEGIN STRATEGY AUGMENTATION -----
      // Augment the new strategy instance with action functions.  These action
      // functions are bound via closure the the request/response pair.  The end
      // goal of the strategy is to invoke *one* of these action methods, in
      // order to indicate successful or failed authentication, redirect to a
      // third-party identity provider, etc.

      /**
       * Authenticate `user`, with optional `info`.
       *
       * Strategies should call this function to successfully authenticate a
       * user.  `user` should be an object supplied by the application after it
       * has been given an opportunity to verify credentials.  `info` is an
       * optional argument containing additional user information.  This is
       * useful for third-party authentication strategies to pass profile
       * details.
       *
       * @param {Object} user
       * @param {Object} info
       * @api public
       */
      strategy.success = function(user, info) {
        if (callback) {
          return callback(null, user, info);
        }

        info = info || {};

        if (plan.successFlash) {
          flashMessage(req, plan.successFlash, info);
        }
        if (plan.successMessage) {
          sessionMessage(req, plan.successMessage, info);
        }
        if (plan.assignProperty) {
          req[plan.assignProperty] = user;
          return transformAuthInfo(info, function(err, tinfo, setAuthInfo) {
            if (err) { return next(err); }
            if (setAuthInfo) {
              req.authInfo = tinfo;
            }
            next();
          });
        }

        req.logIn(user, options, function(err) {
          if (err) { return next(err); }

          function complete() {
            if (plan.successReturnToOrRedirect) {
              var url = plan.successReturnToOrRedirect;
              if (req.session && req.session.returnTo) {
                url = req.session.returnTo;
                delete req.session.returnTo;
              }
              return res.redirect(url);
            }
            if (plan.successRedirect) {
              return res.redirect(plan.successRedirect);
            }
            next();
          }

          transformAuthInfo(info, function(err, tinfo, setAuthInfo) {
            if (err) { return next(err); }
            if (setAuthInfo) {
              req.authInfo = tinfo;
            }
            complete();
          });
        });
      };

      /**
       * Fail authentication, with optional `challenge` and `status`, defaulting
       * to 401.
       *
       * Strategies should call this function to fail an authentication attempt.
       *
       * @param {String} challenge
       * @param {Number} status
       * @api public
       */
      strategy.fail = function(challenge, status) {
        if (typeof challenge == 'number') {
          status = challenge;
          challenge = undefined;
        }

        // push this failure into the accumulator and attempt authentication
        // using the next strategy
        failures.push({ challenge: challenge, status: status });
        attempt(i + 1);
      };

      /**
       * Redirect to `url` with optional `status`, defaulting to 302.
       *
       * Strategies should call this function to redirect the user (via their
       * user agent) to a third-party website for authentication.
       *
       * @param {String} url
       * @param {Number} status
       * @api public
       */
      strategy.redirect = function(url, status) {
        // NOTE: Do not use `res.redirect` from Express, because it can't decide
        //       what it wants.
        //
        //       Express 2.x: res.redirect(url, status)
        //       Express 3.x: res.redirect(status, url) -OR- res.redirect(url, status)
        //         - as of 3.14.0, deprecated warnings are issued if res.redirect(url, status)
        //           is used
        //       Express 4.x: res.redirect(status, url)
        //         - all versions (as of 4.8.7) continue to accept res.redirect(url, status)
        //           but issue deprecated versions

        res.statusCode = status || 302;
        res.setHeader('Location', url);
        res.setHeader('Content-Length', '0');
        res.end();
      };

      /**
       * Pass without making a success or fail decision.
       *
       * Under most circumstances, Strategies should not need to call this
       * function.  It exists primarily to allow previous authentication state
       * to be restored, for example from an HTTP session.
       *
       * @api public
       */
      strategy.pass = function() {
        next();
      };

      /**
       * Internal error while performing authentication.
       *
       * Strategies should call this function when an internal error occurs
       * during the process of performing authentication; for example, if the
       * user directory is not available.
       *
       * @param {Error} err
       * @api public
       */
      strategy.error = function(err) {
        if (callback) {
          return callback(err);
        }

        next(err);
      };

      // ----- END STRATEGY AUGMENTATION -----

      strategy.authenticate(req, options);
    })(0); // attempt
  };
};
